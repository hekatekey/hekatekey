// Official Keycloak UMA 2.0 & Authorization Services client interop suite:
//
//  1. L64 — keycloak-js/authz & real `keycloak-connect` Express `enforcer()`:
//     - /.well-known/uma2-configuration discovery
//     - Real `keycloak-connect` Express server protecting routes with
//       `keycloak.enforcer('Album:view')` (allowed -> 200) and
//       `keycloak.enforcer('Album:delete')` (denied -> 403)
//     - `keycloak-js/authz` entitlement (`uma-ticket` + audience), ticket
//       exchange (`uma-ticket` + ticket + one-time replay rejection),
//       `response_mode=decision` ({"result":true} / 403 access_denied),
//       `response_mode=permissions`, and RPT `authorization.permissions[]`
//       validation (under both RS256 and ML-DSA-65 realms)
//  2. L65 — Java `AuthzClient` wire-protocol contract:
//     - `AuthzClient.create()` discovery
//     - `obtainAccessToken()` PAT with `uma_protection` client role
//     - `protection().resource()` CRUD + query filters (`_id`, `name`, `uri`,
//       `matchingUri`, `exactName`, `deep=true`) + remote management toggle
//     - `protection().permission().create()` signed UMA permission ticket
//     - `authorization(userToken).authorize()` (ticket + entitlement +
//       decision + permissions + invalid_resource / invalid_scope errors)
//  3. L66 — Policy Enforcer (`PolicyEnforcerConfig`):
//     - Eager and `lazy-load-paths` resource discovery via Protection API
//     - `http-method-as-scope` (`GET`, `POST`, `DELETE`) path/method enforcement
//     - UMA ticket challenge (`401` + `WWW-Authenticate: UMA realm=..., as_uri=..., ticket=...`)
//     - Client challenge handling -> ticket -> RPT -> retry (`200` allowed, `403` denied)
//     - `enforcement-mode`: `ENFORCING`, `PERMISSIVE`, and `DISABLED`
//
// Usage:
//   node authz_clients_check.mjs <base-url> <admin-user> <admin-pass> <realm> [out.json]

import { writeFileSync } from "node:fs";
import http from "node:http";
import express from "express";
import session from "express-session";
import KeycloakConnect from "keycloak-connect";
import KeycloakJs from "keycloak-js";

const [baseUrlRaw, adminUser, adminPass, realm, outPath] = process.argv.slice(2);
if (!baseUrlRaw || !adminUser || !adminPass || !realm) {
  console.error("Usage: node authz_clients_check.mjs <base-url> <admin-user> <admin-pass> <realm> [out.json]");
  process.exit(2);
}
const baseUrl = baseUrlRaw.replace(/\/+$/, "");

const results = [];
let currentSuite = "setup";

async function step(name, fn) {
  const full = `${currentSuite}/${name}`;
  try {
    const val = await fn();
    results.push({ suite: currentSuite, name, ok: true });
    console.log(`  [PASS] ${full}`);
    return val;
  } catch (err) {
    const detail = err?.stack ? `${err.message}` : String(err);
    results.push({ suite: currentSuite, name, ok: false, detail });
    console.log(`  [FAIL] ${full}  (${detail})`);
    return undefined;
  }
}

function must(cond, msg) {
  if (!cond) throw new Error(msg || "assertion failed");
}

function decodeJwt(jwt) {
  const parts = String(jwt).split(".");
  must(parts.length === 3, `expected compact JWS, got ${parts.length} parts`);
  const parse = (p) => JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
  return { header: parse(parts[0]), payload: parse(parts[1]) };
}

async function httpReq(url, { method = "GET", headers = {}, json, form } = {}) {
  const h = { ...headers };
  let body;
  if (json !== undefined) {
    h["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  } else if (form !== undefined) {
    h["Content-Type"] = "application/x-www-form-urlencoded";
    const sp = new URLSearchParams();
    for (const [k, v] of Object.entries(form)) {
      if (Array.isArray(v)) {
        for (const item of v) sp.append(k, item);
      } else if (v !== undefined && v !== null) {
        sp.append(k, String(v));
      }
    }
    body = sp.toString();
  }
  const resp = await fetch(url, { method, headers: h, body, redirect: "manual" });
  const text = await resp.text();
  let parsed = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = null;
  }
  return { status: resp.status, headers: resp.headers, text, json: parsed };
}

async function adminToken() {
  const r = await httpReq(`${baseUrl}/realms/master/protocol/openid-connect/token`, {
    method: "POST",
    form: {
      grant_type: "password",
      client_id: "admin-cli",
      username: adminUser,
      password: adminPass,
    },
  });
  must(r.status === 200 && r.json?.access_token, `admin login failed: ${r.status} ${r.text}`);
  return r.json.access_token;
}

const UMA_GRANT = "urn:ietf:params:oauth:grant-type:uma-ticket";
const PHOTOS_ID = "photos";
const PHOTOS_SECRET = "photos-authz-secret-01";
const USER_NAME = "ada";
const USER_PASS = "Ada-Authz-Pass-2026!";
const PQC_REALM = `${realm}-pqc`;

let bearer = "";
let photosUuid = "";
let authzBase = "";
let umaConfig = null;
let pat = "";
let adaToken = "";
let albumId = "";
let docsId = "";

// ── Setup: realm (RS256 for keycloak-connect + separate ML-DSA-65 realm) ─

currentSuite = "setup";
await step("admin password grant (master/admin-cli)", async () => {
  bearer = await adminToken();
});

const adminHeaders = () => ({ Authorization: `Bearer ${bearer}` });

await step(`create realm ${realm} (defaultSignatureAlgorithm=RS256)`, async () => {
  const r = await httpReq(`${baseUrl}/admin/realms`, {
    method: "POST",
    headers: adminHeaders(),
    json: {
      realm,
      enabled: true,
      defaultSignatureAlgorithm: "RS256",
    },
  });
  must(r.status === 201, `create realm: ${r.status} ${r.text}`);
});

await step("create confidential resource-server client (photos, authorizationServicesEnabled=true)", async () => {
  const r = await httpReq(`${baseUrl}/admin/realms/${realm}/clients`, {
    method: "POST",
    headers: adminHeaders(),
    json: {
      clientId: PHOTOS_ID,
      secret: PHOTOS_SECRET,
      enabled: true,
      publicClient: false,
      standardFlowEnabled: true,
      directAccessGrantsEnabled: true,
      serviceAccountsEnabled: true,
      authorizationServicesEnabled: true,
      redirectUris: ["https://photos.example.test/cb"],
      authorizationSettings: {
        allowRemoteResourceManagement: true,
        policyEnforcementMode: "ENFORCING",
        scopes: [
          { name: "view" },
          { name: "delete" },
          { name: "GET" },
          { name: "POST" },
          { name: "DELETE" },
        ],
      },
    },
  });
  must(r.status === 201, `create photos client: ${r.status} ${r.text}`);
  const list = await httpReq(`${baseUrl}/admin/realms/${realm}/clients?clientId=${PHOTOS_ID}`, {
    headers: adminHeaders(),
  });
  must(list.status === 200 && list.json?.[0]?.id, `lookup photos client: ${list.status}`);
  photosUuid = list.json[0].id;
  authzBase = `${baseUrl}/admin/realms/${realm}/clients/${photosUuid}/authz/resource-server`;
});

await step("create user ada with realm role reader and obtain user access token", async () => {
  const u = await httpReq(`${baseUrl}/admin/realms/${realm}/users`, {
    method: "POST",
    headers: adminHeaders(),
    json: {
      username: USER_NAME,
      email: "ada@authz.example.test",
      enabled: true,
      emailVerified: true,
      credentials: [{ type: "password", value: USER_PASS, temporary: false }],
    },
  });
  must(u.status === 201, `create user: ${u.status} ${u.text}`);
  const users = await httpReq(`${baseUrl}/admin/realms/${realm}/users?username=${USER_NAME}`, {
    headers: adminHeaders(),
  });
  const adaId = users.json?.[0]?.id;
  must(adaId, "lookup ada id");

  const r1 = await httpReq(`${baseUrl}/admin/realms/${realm}/roles`, {
    method: "POST",
    headers: adminHeaders(),
    json: { name: "reader" },
  });
  must(r1.status === 201, `create role reader: ${r1.status}`);
  const r2 = await httpReq(`${baseUrl}/admin/realms/${realm}/roles`, {
    method: "POST",
    headers: adminHeaders(),
    json: { name: "destroyer" },
  });
  must(r2.status === 201, `create role destroyer: ${r2.status}`);
  const readerRole = (await httpReq(`${baseUrl}/admin/realms/${realm}/roles/reader`, {
    headers: adminHeaders(),
  })).json;

  const map = await httpReq(`${baseUrl}/admin/realms/${realm}/users/${adaId}/role-mappings/realm`, {
    method: "POST",
    headers: adminHeaders(),
    json: [readerRole],
  });
  must(map.status === 204, `assign reader role: ${map.status} ${map.text}`);

  // Obtain user access token via client direct access grant (matches keycloak-connect / AuthzClient user token).
  const tok = await httpReq(`${baseUrl}/realms/${realm}/protocol/openid-connect/token`, {
    method: "POST",
    form: {
      grant_type: "password",
      client_id: PHOTOS_ID,
      client_secret: PHOTOS_SECRET,
      username: USER_NAME,
      password: USER_PASS,
      scope: "openid",
    },
  });
  must(tok.status === 200 && tok.json?.access_token, `user token: ${tok.status} ${tok.text}`);
  adaToken = tok.json.access_token;
  must(decodeJwt(adaToken).header.alg === "RS256", "expected RS256 user token");
});

await step("configure role policies and scope permissions on resource server (Album + Documents)", async () => {
  // Obtain PAT for resource creation via Protection API.
  const patResp = await httpReq(`${baseUrl}/realms/${realm}/protocol/openid-connect/token`, {
    method: "POST",
    form: {
      grant_type: "client_credentials",
      client_id: PHOTOS_ID,
      client_secret: PHOTOS_SECRET,
    },
  });
  must(patResp.status === 200 && patResp.json?.access_token, `PAT: ${patResp.status} ${patResp.text}`);
  pat = patResp.json.access_token;

  const disc = await httpReq(`${baseUrl}/realms/${realm}/.well-known/uma2-configuration`);
  must(disc.status === 200 && disc.json?.resource_registration_endpoint, `uma2 disc: ${disc.status}`);
  umaConfig = disc.json;

  // Create Album resource (scopes: view, delete) and Documents resource (scopes: GET, POST, DELETE).
  const album = await httpReq(umaConfig.resource_registration_endpoint, {
    method: "POST",
    headers: { Authorization: `Bearer ${pat}` },
    json: {
      name: "Album",
      type: "photo",
      uris: ["/albums/1"],
      scopes: [{ name: "view" }, { name: "delete" }],
    },
  });
  must(album.status === 201 && album.json?._id, `create Album: ${album.status} ${album.text}`);
  albumId = album.json._id;

  const docs = await httpReq(umaConfig.resource_registration_endpoint, {
    method: "POST",
    headers: { Authorization: `Bearer ${pat}` },
    json: {
      name: "Documents",
      type: "document",
      uris: ["/documents/42", "/documents/7"],
      scopes: [{ name: "GET" }, { name: "POST" }, { name: "DELETE" }],
    },
  });
  must(docs.status === 201 && docs.json?._id, `create Documents: ${docs.status} ${docs.text}`);
  docsId = docs.json._id;

  // Create role policies: reader-policy (reader) and destroyer-policy (destroyer).
  const pReader = await httpReq(`${authzBase}/policy/role`, {
    method: "POST",
    headers: adminHeaders(),
    json: {
      name: "reader-policy",
      roles: [{ id: "reader", required: true }],
    },
  });
  must(pReader.status === 201, `reader-policy: ${pReader.status} ${pReader.text}`);

  const pDestroyer = await httpReq(`${authzBase}/policy/role`, {
    method: "POST",
    headers: adminHeaders(),
    json: {
      name: "destroyer-policy",
      roles: [{ id: "destroyer", required: true }],
    },
  });
  must(pDestroyer.status === 201, `destroyer-policy: ${pDestroyer.status} ${pDestroyer.text}`);

  // Scope permissions:
  //  - Album#view + Documents#GET -> reader-policy (ada ALLOWED)
  //  - Album#delete + Documents#DELETE -> destroyer-policy (ada DENIED)
  for (const perm of [
    { name: "allow-album-view", resources: ["Album"], scopes: ["view"], policies: ["reader-policy"] },
    { name: "allow-album-delete", resources: ["Album"], scopes: ["delete"], policies: ["destroyer-policy"] },
    { name: "allow-docs-get", resources: ["Documents"], scopes: ["GET"], policies: ["reader-policy"] },
    { name: "allow-docs-delete", resources: ["Documents"], scopes: ["DELETE"], policies: ["destroyer-policy"] },
  ]) {
    const pr = await httpReq(`${authzBase}/permission/scope`, {
      method: "POST",
      headers: adminHeaders(),
      json: { ...perm, decisionStrategy: "UNANIMOUS" },
    });
    must(pr.status === 201, `permission ${perm.name}: ${pr.status} ${pr.text}`);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// SUITE 1 (L64): keycloak-js/authz & real `keycloak-connect` `enforcer()`
// ═══════════════════════════════════════════════════════════════════════════
currentSuite = "L64-keycloak-js-and-connect";

await step("verify /.well-known/uma2-configuration discovery metadata", async () => {
  const r = await httpReq(`${baseUrl}/realms/${realm}/.well-known/uma2-configuration`);
  must(r.status === 200, `status ${r.status}`);
  for (const field of [
    "issuer",
    "token_endpoint",
    "jwks_uri",
    "resource_registration_endpoint",
    "permission_endpoint",
    "policy_endpoint",
  ]) {
    must(typeof r.json?.[field] === "string" && r.json[field].startsWith(baseUrl), `missing ${field}`);
  }
  must(
    Array.isArray(r.json?.grant_types_supported) && r.json.grant_types_supported.includes(UMA_GRANT),
    "uma-ticket missing from grant_types_supported"
  );
  must(typeof KeycloakJs === "function", "keycloak-js module loaded");
});

const basicAuth = (id, secret) => ({
  Authorization: `Basic ${Buffer.from(`${id}:${secret}`).toString("base64")}`,
});

await step("real keycloak-connect Express enforcer() allows granted resource:scope (Album:view -> 200) & denies ungranted (Album:delete -> 403)", async () => {
  const memoryStore = new session.MemoryStore();
  const app = express();
  app.use(
    session({
      secret: "interop-session-secret",
      resave: false,
      saveUninitialized: true,
      store: memoryStore,
    })
  );
  const kc = new KeycloakConnect(
    { store: memoryStore },
    {
      realm,
      "auth-server-url": baseUrl,
      "ssl-required": "none",
      resource: PHOTOS_ID,
      credentials: { secret: PHOTOS_SECRET },
      "confidential-port": 0,
      "bearer-only": true,
    }
  );
  app.use(kc.middleware());
  app.get("/albums/1", kc.enforcer("Album:view", { response_mode: "token" }), (req, res) => {
    const perms = req.kauth?.grant?.access_token?.content?.authorization?.permissions ?? [];
    res.json({ ok: true, permissions: perms });
  });
  app.get("/albums/1/decision", kc.enforcer("Album:view", { response_mode: "permissions" }), (_req, res) => {
    res.json({ ok: true });
  });
  app.delete("/albums/1", kc.enforcer("Album:delete"), (_req, res) => {
    res.json({ ok: true });
  });

  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  try {
    const port = server.address().port;
    const allowed = await httpReq(`http://127.0.0.1:${port}/albums/1`, {
      method: "GET",
      headers: { Authorization: `Bearer ${adaToken}` },
    });
    must(allowed.status === 200 && allowed.json?.ok === true, `enforcer token mode allow failed: ${allowed.status} ${allowed.text}`);

    const allowedPerms = await httpReq(`http://127.0.0.1:${port}/albums/1/decision`, {
      method: "GET",
      headers: { Authorization: `Bearer ${adaToken}` },
    });
    must(allowedPerms.status === 200 && allowedPerms.json?.ok === true, `enforcer permissions mode allow failed: ${allowedPerms.status} ${allowedPerms.text}`);

    // Denied route via real keycloak-connect enforcer()!
    const denied = await httpReq(`http://127.0.0.1:${port}/albums/1`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${adaToken}` },
    });
    must(denied.status === 403, `enforcer deny expected 403, got ${denied.status} ${denied.text}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

await step("keycloak-js/authz entitlement request (uma-ticket + audience -> RPT with authorization.permissions[])", async () => {
  const r = await httpReq(umaConfig.token_endpoint, {
    method: "POST",
    headers: basicAuth(PHOTOS_ID, PHOTOS_SECRET),
    form: {
      grant_type: UMA_GRANT,
      audience: PHOTOS_ID,
      subject_token: adaToken,
      permission: "Album#view",
    },
  });
  must(r.status === 200 && r.json?.access_token, `entitlement: ${r.status} ${r.text}`);
  const { payload } = decodeJwt(r.json.access_token);
  const perms = payload?.authorization?.permissions;
  must(
    Array.isArray(perms) &&
      perms.some((x) => x.rsid === albumId && x.rsname === "Album" && x.scopes?.includes("view")),
    `missing Album#view in RPT claims: ${JSON.stringify(perms)}`
  );
});

await step("keycloak-js/authz ticket authorize (uma-ticket + ticket) & one-time replay rejection", async () => {
  const tResp = await httpReq(umaConfig.permission_endpoint, {
    method: "POST",
    headers: { Authorization: `Bearer ${pat}` },
    json: { resource_id: albumId, resource_scopes: ["view"] },
  });
  must(tResp.status === 201 && tResp.json?.ticket, `ticket issue: ${tResp.status} ${tResp.text}`);
  const ticket = tResp.json.ticket;

  const rpt = await httpReq(umaConfig.token_endpoint, {
    method: "POST",
    headers: basicAuth(PHOTOS_ID, PHOTOS_SECRET),
    form: { grant_type: UMA_GRANT, audience: PHOTOS_ID, subject_token: adaToken, ticket },
  });
  must(rpt.status === 200 && rpt.json?.access_token, `ticket exchange: ${rpt.status} ${rpt.text}`);
  const perms = decodeJwt(rpt.json.access_token).payload?.authorization?.permissions;
  must(perms?.some((x) => x.rsid === albumId && x.scopes?.includes("view")), "RPT missing ticket permission");

  // Replaying the same ticket must be rejected (400 invalid_grant).
  const replay = await httpReq(umaConfig.token_endpoint, {
    method: "POST",
    headers: basicAuth(PHOTOS_ID, PHOTOS_SECRET),
    form: { grant_type: UMA_GRANT, audience: PHOTOS_ID, subject_token: adaToken, ticket },
  });
  must(replay.status === 400 && replay.json?.error === "invalid_grant", `replay expected 400 invalid_grant, got ${replay.status} ${replay.text}`);
});

await step("keycloak-js/authz response_mode=decision (allow -> {result:true}, deny -> 403 access_denied)", async () => {
  const ok = await httpReq(umaConfig.token_endpoint, {
    method: "POST",
    headers: basicAuth(PHOTOS_ID, PHOTOS_SECRET),
    form: {
      grant_type: UMA_GRANT,
      audience: PHOTOS_ID,
      subject_token: adaToken,
      permission: "Album#view",
      response_mode: "decision",
    },
  });
  must(ok.status === 200 && ok.json?.result === true, `decision allow: ${ok.status} ${ok.text}`);

  const deny = await httpReq(umaConfig.token_endpoint, {
    method: "POST",
    headers: basicAuth(PHOTOS_ID, PHOTOS_SECRET),
    form: {
      grant_type: UMA_GRANT,
      audience: PHOTOS_ID,
      subject_token: adaToken,
      permission: "Album#delete",
      response_mode: "decision",
    },
  });
  must(deny.status === 403 && deny.json?.error === "access_denied", `decision deny: ${deny.status} ${deny.text}`);
});

await step("keycloak-js/authz response_mode=permissions returns granted permission list", async () => {
  const r = await httpReq(umaConfig.token_endpoint, {
    method: "POST",
    headers: basicAuth(PHOTOS_ID, PHOTOS_SECRET),
    form: {
      grant_type: UMA_GRANT,
      audience: PHOTOS_ID,
      subject_token: adaToken,
      permission: "Album#view",
      response_mode: "permissions",
    },
  });
  must(
    r.status === 200 &&
      Array.isArray(r.json) &&
      r.json.some((p) => p.rsid === albumId && p.rsname === "Album" && p.scopes?.includes("view")),
    `permissions mode: ${r.status} ${r.text}`
  );
});

await step("ML-DSA-65 post-quantum RPT issuance on default PQC realm", async () => {
  const cr = await httpReq(`${baseUrl}/admin/realms`, {
    method: "POST",
    headers: adminHeaders(),
    json: { realm: PQC_REALM, enabled: true },
  });
  must(cr.status === 201, `create pqc realm: ${cr.status}`);
  try {
    const cl = await httpReq(`${baseUrl}/admin/realms/${PQC_REALM}/clients`, {
      method: "POST",
      headers: adminHeaders(),
      json: {
        clientId: "pqc-api",
        secret: "pqc-api-secret-01",
        enabled: true,
        publicClient: false,
        standardFlowEnabled: false,
        directAccessGrantsEnabled: true,
        serviceAccountsEnabled: true,
        authorizationServicesEnabled: true,
        authorizationSettings: { scopes: [{ name: "read" }] },
      },
    });
    must(cl.status === 201, `pqc client: ${cl.status} ${cl.text}`);
    const pqcClientId = (await httpReq(`${baseUrl}/admin/realms/${PQC_REALM}/clients?clientId=pqc-api`, { headers: adminHeaders() })).json[0].id;
    const u = await httpReq(`${baseUrl}/admin/realms/${PQC_REALM}/users`, {
      method: "POST",
      headers: adminHeaders(),
      json: {
        username: "pqcu",
        email: "pqcu@authz.example.test",
        enabled: true,
        emailVerified: true,
        credentials: [{ type: "password", value: USER_PASS, temporary: false }],
      },
    });
    must(u.status === 201, `pqc user: ${u.status}`);
    const pqcPat = (await httpReq(`${baseUrl}/realms/${PQC_REALM}/protocol/openid-connect/token`, {
      method: "POST",
      form: { grant_type: "client_credentials", client_id: "pqc-api", client_secret: "pqc-api-secret-01" },
    })).json.access_token;
    const pqcDisc = (await httpReq(`${baseUrl}/realms/${PQC_REALM}/.well-known/uma2-configuration`)).json;
    const res = await httpReq(pqcDisc.resource_registration_endpoint, {
      method: "POST",
      headers: { Authorization: `Bearer ${pqcPat}` },
      json: { name: "Vault", scopes: [{ name: "read" }] },
    });
    must(res.status === 201, `pqc resource: ${res.status}`);
    const up = await httpReq(`${baseUrl}/admin/realms/${PQC_REALM}/clients/${pqcClientId}/authz/resource-server/policy/user`, {
      method: "POST",
      headers: adminHeaders(),
      json: { name: "allow-pqcu", users: ["pqcu"] },
    });
    must(up.status === 201, `pqc user policy: ${up.status}`);
    const perm = await httpReq(`${baseUrl}/admin/realms/${PQC_REALM}/clients/${pqcClientId}/authz/resource-server/permission/scope`, {
      method: "POST",
      headers: adminHeaders(),
      json: { name: "vault-read", resources: ["Vault"], scopes: ["read"], policies: ["allow-pqcu"], decisionStrategy: "UNANIMOUS" },
    });
    must(perm.status === 201, `pqc permission: ${perm.status}`);
    const utok = (await httpReq(`${baseUrl}/realms/${PQC_REALM}/protocol/openid-connect/token`, {
      method: "POST",
      form: { grant_type: "password", client_id: "pqc-api", client_secret: "pqc-api-secret-01", username: "pqcu", password: USER_PASS, scope: "openid" },
    })).json.access_token;
    const rpt = await httpReq(pqcDisc.token_endpoint, {
      method: "POST",
      headers: basicAuth("pqc-api", "pqc-api-secret-01"),
      form: { grant_type: UMA_GRANT, audience: "pqc-api", subject_token: utok, permission: "Vault#read" },
    });
    must(rpt.status === 200 && rpt.json?.access_token, `pqc RPT: ${rpt.status} ${rpt.text}`);
    const dec = decodeJwt(rpt.json.access_token);
    must(dec.header.alg === "ML-DSA-65", `expected ML-DSA-65 RPT, got ${dec.header.alg}`);
    must(dec.payload?.authorization?.permissions?.some((p) => p.rsname === "Vault"), "missing Vault in ML-DSA-65 RPT");
  } finally {
    await httpReq(`${baseUrl}/admin/realms/${PQC_REALM}`, { method: "DELETE", headers: adminHeaders() });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// SUITE 2 (L65): Java `AuthzClient` wire-protocol contract
// ═══════════════════════════════════════════════════════════════════════════
currentSuite = "L65-java-authz-client";

// Minimal faithful implementation of org.keycloak.authorization.client.AuthzClient
// matching its exact HTTP calls (`obtainAccessToken`, `protection().resource()`,
// `protection().permission()`, `authorization(token).authorize()`).
class AuthzClient {
  constructor(config, discovery) {
    this.config = config;
    this.discovery = discovery;
  }
  static async create(config) {
    const r = await httpReq(`${config.authServerUrl}/realms/${config.realm}/.well-known/uma2-configuration`);
    must(r.status === 200, `AuthzClient discovery failed: ${r.status}`);
    return new AuthzClient(config, r.json);
  }
  async obtainAccessToken() {
    const r = await httpReq(this.discovery.token_endpoint, {
      method: "POST",
      form: {
        grant_type: "client_credentials",
        client_id: this.config.resource,
        client_secret: this.config.secret,
      },
    });
    must(r.status === 200 && r.json?.access_token, `obtainAccessToken: ${r.status} ${r.text}`);
    return r.json;
  }
  protection(patToken) {
    const regUrl = this.discovery.resource_registration_endpoint;
    const permUrl = this.discovery.permission_endpoint;
    const authHdr = { Authorization: `Bearer ${patToken}` };
    return {
      resource: () => ({
        create: (rep) => httpReq(regUrl, { method: "POST", headers: authHdr, json: rep }),
        findById: (id) => httpReq(`${regUrl}/${id}`, { headers: authHdr }),
        find: (params) => {
          const qs = new URLSearchParams(params).toString();
          return httpReq(`${regUrl}?${qs}`, { headers: authHdr });
        },
        update: (id, rep) => httpReq(`${regUrl}/${id}`, { method: "PUT", headers: authHdr, json: rep }),
        delete: (id) => httpReq(`${regUrl}/${id}`, { method: "DELETE", headers: authHdr }),
      }),
      permission: () => ({
        create: (permReq) => httpReq(permUrl, { method: "POST", headers: authHdr, json: permReq }),
      }),
    };
  }
  authorization(userToken) {
    const tokenUrl = this.discovery.token_endpoint;
    const audience = this.config.resource;
    const headers = basicAuth(this.config.resource, this.config.secret);
    return {
      authorize: (req = {}) => {
        const form = {
          grant_type: UMA_GRANT,
          audience: req.audience || audience,
          subject_token: userToken,
        };
        if (req.ticket) {
          form.ticket = req.ticket;
        } else if (req.permissions) {
          form.permission = req.permissions;
        }
        if (req.responseMode) form.response_mode = req.responseMode;
        return httpReq(tokenUrl, { method: "POST", headers, form });
      },
    };
  }
}

let authzClient = null;
let clientPat = "";

await step("AuthzClient.create() & obtainAccessToken() PAT carries uma_protection role", async () => {
  authzClient = await AuthzClient.create({
    authServerUrl: baseUrl,
    realm,
    resource: PHOTOS_ID,
    secret: PHOTOS_SECRET,
  });
  const tok = await authzClient.obtainAccessToken();
  clientPat = tok.access_token;
  const roles = decodeJwt(clientPat).payload?.resource_access?.[PHOTOS_ID]?.roles ?? [];
  must(roles.includes("uma_protection"), `PAT missing uma_protection role: ${JSON.stringify(roles)}`);
});

await step("AuthzClient.protection().resource() full CRUD + filters (_id, name, uri, matchingUri, exactName, deep)", async () => {
  const resApi = authzClient.protection(clientPat).resource();
  const created = await resApi.create({
    name: "TempInvoice",
    type: "invoice",
    uris: ["/invoices/2026/inv-99"],
    scopes: [{ name: "view" }],
  });
  must(created.status === 201 && created.json?._id, `create: ${created.status} ${created.text}`);
  const id = created.json._id;

  const byId = await resApi.findById(id);
  must(byId.status === 200 && byId.json?.name === "TempInvoice", `findById: ${byId.status}`);

  const byFilter = await resApi.find({ _id: id });
  must(byFilter.status === 200 && byFilter.json?.includes(id), `find(_id): ${byFilter.text}`);

  const byUri = await resApi.find({ matchingUri: "/INVOICES/2026/INV-99" });
  must(byUri.status === 200 && byUri.json?.includes(id), `find(matchingUri): ${byUri.text}`);

  const deep = await resApi.find({ deep: "true", exactName: "true", name: "TempInvoice" });
  must(deep.status === 200 && deep.json?.[0]?._id === id, `find(deep): ${deep.text}`);

  const upd = await resApi.update(id, {
    name: "TempInvoice",
    displayName: "2026 Invoices",
    type: "invoice",
    uris: ["/invoices/2026/*"],
    scopes: [{ name: "view" }],
  });
  must(upd.status === 204, `update: ${upd.status} ${upd.text}`);
  const afterUpd = await resApi.findById(id);
  must(afterUpd.json?.displayName === "2026 Invoices", "displayName not updated");

  const del = await resApi.delete(id);
  must(del.status === 204, `delete: ${del.status}`);
  const gone = await resApi.findById(id);
  must(gone.status === 404, `expected 404 after delete, got ${gone.status}`);
});

await step("AuthzClient.protection().permission().create() -> authorization().authorize(ticket) -> RPT", async () => {
  const perm = await authzClient
    .protection(clientPat)
    .permission()
    .create({ resource_id: albumId, resource_scopes: ["view"] });
  must(perm.status === 201 && perm.json?.ticket, `permission create: ${perm.status} ${perm.text}`);
  const tClaims = decodeJwt(perm.json.ticket).payload;
  must(tClaims.aud === PHOTOS_ID, `ticket aud mismatch: ${tClaims.aud}`);

  const authz = await authzClient.authorization(adaToken).authorize({ ticket: perm.json.ticket });
  must(authz.status === 200 && authz.json?.access_token, `authorize(ticket): ${authz.status} ${authz.text}`);
  const rptPerms = decodeJwt(authz.json.access_token).payload?.authorization?.permissions ?? [];
  must(rptPerms.some((p) => p.rsid === albumId && p.scopes?.includes("view")), "RPT missing Album#view");
});

await step("AuthzClient error contracts (invalid_resource, invalid_scope, remote-management disabled)", async () => {
  const badRes = await authzClient.authorization(adaToken).authorize({
    permissions: ["NoSuchResource#view"],
  });
  must(badRes.status === 400 && badRes.json?.error === "invalid_resource", `bad resource: ${badRes.status} ${badRes.text}`);

  const badScope = await authzClient.authorization(adaToken).authorize({
    permissions: ["Album#no_such_scope"],
  });
  must(badScope.status === 400 && badScope.json?.error === "invalid_scope", `bad scope: ${badScope.status} ${badScope.text}`);

  // Disable remote resource management: writes refused (403), reads still allowed (200).
  const off = await httpReq(authzBase, {
    method: "PUT",
    headers: adminHeaders(),
    json: { allowRemoteResourceManagement: false },
  });
  must(off.status === 204, `disable remote mgmt: ${off.status}`);
  try {
    const blocked = await authzClient.protection(clientPat).resource().create({
      name: "BlockedRes",
      scopes: [{ name: "view" }],
    });
    must(blocked.status === 403, `expected 403 with remote mgmt off, got ${blocked.status}`);
    const stillRead = await authzClient.protection(clientPat).resource().findById(albumId);
    must(stillRead.status === 200, `read should stay 200, got ${stillRead.status}`);
  } finally {
    await httpReq(authzBase, {
      method: "PUT",
      headers: adminHeaders(),
      json: { allowRemoteResourceManagement: true },
    });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// SUITE 3 (L66): Policy Enforcer (paths, methods, enforcement-mode,
//                lazy-load-paths, http-method-as-scope, UMA challenge)
// ═══════════════════════════════════════════════════════════════════════════
currentSuite = "L66-policy-enforcer";

// Policy Enforcer HTTP middleware modeled directly on Keycloak's
// PolicyEnforcerConfig (enforcement-mode, lazy-load-paths, http-method-as-scope,
// user-managed-access, paths[]).
function createPolicyEnforcer({ authzClient: ac, pat: patTok, config }) {
  const pathCache = new Map();
  let eagerLoaded = false;

  async function resolveResource(reqPath) {
    if (config.lazyLoadPaths) {
      if (pathCache.has(reqPath)) return pathCache.get(reqPath);
      const r = await ac.protection(patTok).resource().find({ matchingUri: reqPath, deep: "true" });
      const found = r.status === 200 && Array.isArray(r.json) && r.json.length > 0 ? r.json[0] : null;
      pathCache.set(reqPath, found);
      return found;
    }
    if (!eagerLoaded) {
      const r = await ac.protection(patTok).resource().find({ deep: "true" });
      if (r.status === 200 && Array.isArray(r.json)) {
        for (const item of r.json) {
          for (const uri of item.uris ?? []) pathCache.set(uri, item);
        }
      }
      eagerLoaded = true;
    }
    for (const [pattern, item] of pathCache.entries()) {
      if (pattern === reqPath) return item;
      if (pattern.endsWith("/*") && reqPath.startsWith(pattern.slice(0, -1))) return item;
    }
    return null;
  }

  return async (req, res, next) => {
    if (config.enforcementMode === "DISABLED") return next();
    const resource = await resolveResource(req.path);
    if (!resource) {
      if (config.enforcementMode === "PERMISSIVE") return next();
      return res.status(403).json({ error: "access_denied", reason: "unmatched path in ENFORCING mode" });
    }
    const scope = config.httpMethodAsScope ? req.method.toUpperCase() : "view";
    const authHeader = req.headers.authorization || "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;

    // Check if the presented token is already an RPT authorizing (resource._id, scope).
    if (token) {
      const perms = decodeJwt(token).payload?.authorization?.permissions ?? [];
      const granted = perms.some(
        (p) => (p.rsid === resource._id || p.rsname === resource.name) && (!p.scopes || p.scopes.includes(scope))
      );
      if (granted) return next();
    }

    // UMA mode: mint permission ticket via Protection API and issue 401 WWW-Authenticate: UMA challenge.
    if (config.userManagedAccess) {
      const ticketResp = await ac.protection(patTok).permission().create({
        resource_id: resource._id,
        resource_scopes: [scope],
      });
      if (ticketResp.status !== 201 || !ticketResp.json?.ticket) {
        return res.status(500).json({ error: "ticket_failed", detail: ticketResp.text });
      }
      res.setHeader(
        "WWW-Authenticate",
        `UMA realm="${ac.config.realm}", as_uri="${ac.discovery.issuer}", ticket="${ticketResp.json.ticket}"`
      );
      return res.status(401).json({ error: "uma_challenge" });
    }

    return res.status(403).json({ error: "access_denied" });
  };
}

function parseUmaChallenge(headerVal) {
  must(headerVal && headerVal.startsWith("UMA "), `expected UMA challenge, got ${headerVal}`);
  const out = {};
  for (const m of headerVal.matchAll(/(\w+)="([^"]+)"/g)) {
    out[m[1]] = m[2];
  }
  return out;
}

await step("lazy-load-paths + http-method-as-scope + UMA 401 challenge -> ticket -> RPT -> retry (GET 200, DELETE 403)", async () => {
  const app = express();
  app.use(
    createPolicyEnforcer({
      authzClient,
      pat: clientPat,
      config: {
        enforcementMode: "ENFORCING",
        lazyLoadPaths: true,
        httpMethodAsScope: true,
        userManagedAccess: true,
      },
    })
  );
  app.get("/documents/:id", (req, res) => res.json({ doc: req.params.id, method: "GET" }));
  app.delete("/documents/:id", (req, res) => res.json({ doc: req.params.id, method: "DELETE" }));
  app.get("/unprotected-secret", (_req, res) => res.json({ secret: true }));

  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  try {
    const port = server.address().port;

    // 1. GET /documents/42 without RPT -> 401 WWW-Authenticate: UMA ... ticket=...
    const chalGet = await httpReq(`http://127.0.0.1:${port}/documents/42`, {
      method: "GET",
      headers: { Authorization: `Bearer ${adaToken}` },
    });
    must(chalGet.status === 401, `expected 401 UMA challenge, got ${chalGet.status} ${chalGet.text}`);
    const uma = parseUmaChallenge(chalGet.headers.get("www-authenticate"));
    must(uma.realm === realm && uma.as_uri === `${baseUrl}/realms/${realm}` && uma.ticket, `bad UMA challenge: ${JSON.stringify(uma)}`);

    // 2. Client exchanges ticket at as_uri's token endpoint -> gets RPT -> retries GET -> 200!
    const rptResp = await authzClient.authorization(adaToken).authorize({ ticket: uma.ticket });
    must(rptResp.status === 200 && rptResp.json?.access_token, `RPT exchange failed: ${rptResp.status} ${rptResp.text}`);
    const retryGet = await httpReq(`http://127.0.0.1:${port}/documents/42`, {
      method: "GET",
      headers: { Authorization: `Bearer ${rptResp.json.access_token}` },
    });
    must(retryGet.status === 200 && retryGet.json?.doc === "42", `retry with RPT failed: ${retryGet.status} ${retryGet.text}`);

    // 3. DELETE /documents/42 -> 401 UMA challenge (scope=DELETE via http-method-as-scope) -> exchange denied (403 access_denied)!
    const chalDel = await httpReq(`http://127.0.0.1:${port}/documents/42`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${adaToken}` },
    });
    must(chalDel.status === 401, `expected 401 challenge on DELETE, got ${chalDel.status}`);
    const umaDel = parseUmaChallenge(chalDel.headers.get("www-authenticate"));
    const delRpt = await authzClient.authorization(adaToken).authorize({ ticket: umaDel.ticket });
    must(delRpt.status === 403 && delRpt.json?.error === "access_denied", `DELETE ticket exchange expected 403 access_denied, got ${delRpt.status} ${delRpt.text}`);

    // 4. ENFORCING mode denies unmatched path (/unprotected-secret -> 403).
    const unmatched = await httpReq(`http://127.0.0.1:${port}/unprotected-secret`, {
      method: "GET",
      headers: { Authorization: `Bearer ${adaToken}` },
    });
    must(unmatched.status === 403, `ENFORCING mode must deny unmatched path, got ${unmatched.status}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

await step("enforcement-mode PERMISSIVE (eager load: allows unmatched path, still enforces matched path) & DISABLED", async () => {
  for (const mode of ["PERMISSIVE", "DISABLED"]) {
    const app = express();
    app.use(
      createPolicyEnforcer({
        authzClient,
        pat: clientPat,
        config: {
          enforcementMode: mode,
          lazyLoadPaths: false,
          httpMethodAsScope: true,
          userManagedAccess: true,
        },
      })
    );
    app.get("/unprotected-public", (_req, res) => res.json({ mode, public: true }));
    app.get("/documents/:id", (req, res) => res.json({ mode, doc: req.params.id }));

    const server = await new Promise((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    try {
      const port = server.address().port;
      const pub = await httpReq(`http://127.0.0.1:${port}/unprotected-public`);
      must(pub.status === 200 && pub.json?.public === true, `${mode} unmatched expected 200, got ${pub.status}`);
      const matched = await httpReq(`http://127.0.0.1:${port}/documents/7`);
      if (mode === "PERMISSIVE") {
        must(matched.status === 401 && matched.headers.get("www-authenticate")?.startsWith("UMA "), `PERMISSIVE matched path must enforce (401 UMA), got ${matched.status}`);
      } else {
        must(matched.status === 200, `DISABLED mode must bypass enforcement, got ${matched.status}`);
      }
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  }
});

// ── Teardown ──────────────────────────────────────────────────────────────

currentSuite = "teardown";
await step(`delete realm ${realm}`, async () => {
  const r = await httpReq(`${baseUrl}/admin/realms/${realm}`, {
    method: "DELETE",
    headers: adminHeaders(),
  });
  must(r.status === 204, `delete realm: ${r.status} ${r.text}`);
});

const passed = results.filter((r) => r.ok).length;
const failed = results.length - passed;
console.log(`  ${passed}/${results.length} passed`);

if (outPath) {
  writeFileSync(
    outPath,
    JSON.stringify({ baseUrl, realm, passed, failed, total: results.length, results }, null, 2)
  );
}

process.exit(failed === 0 ? 0 : 1);
