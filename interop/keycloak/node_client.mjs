// Node clients against a target (Hekatekey or Keycloak), configured exactly
// as for Keycloak:
//
// 1. openid-client (v6), discovered from the issuer `{base}/realms/{realm}`:
//    authorization code + PKCE through the hosted login (state, nonce, the
//    RFC 9207 `iss` response parameter and the ID token are validated by
//    the library), UserInfo, introspection, refresh, revocation, the end
//    session URL;
// 2. a resource server that checks access tokens with jose against the
//    realm's `certs` (what keycloak-connect / any Keycloak-protected API
//    does);
// 3. keycloak-js's own logic, without a browser: endpoint URLs built from
//    `url` + `realm` (no discovery), every token decoded with jwt-decode
//    (as keycloak-js does: an opaque refresh token makes it throw),
//    hasRealmRole / hasResourceRole, sessionId from `sid`, updateToken's
//    refresh request.
//
// Usage: node node_client.mjs <target.json> <report.json>

import { readFileSync, writeFileSync } from "node:fs";
import * as client from "openid-client";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { jwtDecode } from "jwt-decode";

const [targetPath, reportPath] = process.argv.slice(2);
const t = JSON.parse(readFileSync(targetPath, "utf8"));
const realmUrl = `${t.base}/realms/${t.realm}`;
const report = { target: t.name };
const results = [];

function check(ok, name, detail = "") {
  results.push([!!ok, name]);
  console.log(`  [${ok ? "PASS" : "FAIL"}] ${name}${detail ? `  (${detail})` : ""}`);
  return !!ok;
}

// A scripted browser: cookies, redirects, the first form with a password
// field (Keycloak: username, Hekatekey: email), a consent form if any.
async function signIn(url, username, password, redirectUri) {
  const jar = new Map();
  const cookieHeader = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  const remember = (response) => {
    for (const line of response.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const i = pair.indexOf("=");
      jar.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
    }
  };
  const go = async (method, target, form) => {
    const headers = { cookie: cookieHeader() };
    let body;
    if (form) {
      headers["content-type"] = "application/x-www-form-urlencoded";
      headers["sec-fetch-site"] = "same-origin";
      body = new URLSearchParams(form).toString();
    }
    const response = await fetch(target, { method, headers, body, redirect: "manual" });
    remember(response);
    return { response, url: target, text: await response.text() };
  };
  let page = await go("GET", url);
  for (let step = 0; step < 30; step++) {
    const { response } = page;
    if (response.status >= 300 && response.status < 400) {
      const next = new URL(response.headers.get("location"), page.url).toString();
      if (next.startsWith(redirectUri)) return next;
      page = await go("GET", next);
      continue;
    }
    const forms = [...page.text.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)];
    const attr = (tag, name) => (tag.match(new RegExp(`\\b${name}="([^"]*)"`, "i")) || [])[1];
    const decode = (s) =>
      (s ?? "")
        .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
        .replace(/&#([0-9]+);/g, (_, dec) => String.fromCodePoint(Number(dec)))
        .replaceAll("&quot;", '"')
        .replaceAll("&amp;", "&");
    const pick = (re) => forms.find(([, , inner]) => re.test(inner));
    let form = pick(/name="password"/);
    const fields = [];
    if (form) {
      const inner = form[2];
      for (const [tag] of inner.matchAll(/<input\b[^>]*>/gi)) {
        if (attr(tag, "type") === "hidden" && attr(tag, "name")) fields.push([attr(tag, "name"), decode(attr(tag, "value"))]);
      }
      fields.push([/name="username"/.test(inner) ? "username" : "email", username], ["password", password]);
    } else {
      form = pick(/name="decision"/);
      if (!form) throw new Error(`no sign-in or consent form at ${page.url} (${response.status})`);
      for (const [tag] of form[2].matchAll(/<input\b[^>]*>/gi)) {
        if (attr(tag, "type") === "hidden" && attr(tag, "name")) fields.push([attr(tag, "name"), decode(attr(tag, "value"))]);
      }
      fields.push(["decision", "approve"]);
    }
    const action = new URL(decode(attr(form[1], "action")) || page.url, page.url).toString();
    page = await go("POST", action, fields);
  }
  throw new Error("too many steps");
}

try {
  // ── 1. openid-client ──────────────────────────────────────────────────
  console.log(`\n== openid-client against ${t.name} (${realmUrl})`);
  const config = await client.discovery(new URL(realmUrl), t.client_id, t.client_secret, undefined, {
    execute: [client.allowInsecureRequests],
  });
  const meta = config.serverMetadata();
  check(meta.issuer === realmUrl, "discovery(): issuer is the realm", meta.issuer);
  const verifier = client.randomPKCECodeVerifier();
  const state = client.randomState();
  const nonce = client.randomNonce();
  const authUrl = client.buildAuthorizationUrl(config, {
    redirect_uri: t.redirect_uri,
    scope: "openid profile email",
    code_challenge: await client.calculatePKCECodeChallenge(verifier),
    code_challenge_method: "S256",
    state,
    nonce,
  });
  const landing = await signIn(authUrl.toString(), t.username, t.password, t.redirect_uri);
  const tokens = await client.authorizationCodeGrant(config, new URL(landing), {
    pkceCodeVerifier: verifier,
    expectedState: state,
    expectedNonce: nonce,
  });
  const idClaims = tokens.claims();
  check(idClaims?.iss === realmUrl, "authorizationCodeGrant(): ID token validated", idClaims?.iss);
  report.node_token_response = Object.keys(tokens).sort();

  const userinfo = await client.fetchUserInfo(config, tokens.access_token, idClaims.sub);
  check(userinfo.sub === idClaims.sub, "fetchUserInfo(): same subject");
  const introspection = await client.tokenIntrospection(config, tokens.access_token);
  check(introspection.active === true, "tokenIntrospection(): active", JSON.stringify(introspection).slice(0, 120));

  // ── 2. a resource server checking the access token ────────────────────
  const jwks = createRemoteJWKSet(new URL(meta.jwks_uri));
  try {
    const { payload } = await jwtVerify(tokens.access_token, jwks, { issuer: realmUrl });
    check(payload.azp === t.client_id, "jose jwtVerify(access token, certs, issuer)", `alg ${jwtDecode(tokens.access_token, { header: true }).alg}`);
  } catch (e) {
    check(false, "jose jwtVerify(access token, certs, issuer)", String(e));
  }

  // ── 3. keycloak-js logic ──────────────────────────────────────────────
  console.log(`\n== keycloak-js logic against ${t.name}`);
  const kc = {};
  try {
    kc.tokenParsed = jwtDecode(tokens.access_token);
    kc.idTokenParsed = jwtDecode(tokens.id_token);
    kc.refreshTokenParsed = jwtDecode(tokens.refresh_token);
    check(true, "jwtDecode(access, id, refresh token)");
  } catch (e) {
    check(false, "jwtDecode(access, id, refresh token)", String(e));
  }
  kc.sessionId = kc.tokenParsed?.sid;
  kc.subject = kc.tokenParsed?.sub;
  kc.realmAccess = kc.tokenParsed?.realm_access;
  kc.resourceAccess = kc.tokenParsed?.resource_access;
  const hasRealmRole = (role) => !!kc.realmAccess && kc.realmAccess.roles.includes(role);
  const hasResourceRole = (role, resource) => !!kc.resourceAccess?.[resource]?.roles.includes(role);
  check(hasRealmRole("offline_access") && hasRealmRole(`default-roles-${t.realm}`), "hasRealmRole(offline_access, default-roles-<realm>)");
  check(hasResourceRole("view-profile", "account"), "hasResourceRole(view-profile, account)");
  check(!!kc.sessionId, "sessionId (sid)");
  check(kc.tokenParsed?.preferred_username === t.username, "tokenParsed.preferred_username");
  check(kc.tokenParsed?.typ === "Bearer" && kc.idTokenParsed?.typ === "ID" && kc.refreshTokenParsed?.typ === "Refresh", "typ Bearer / ID / Refresh");
  // updateToken(): keycloak-js posts to the URL it builds itself.
  const refreshResponse = await fetch(`${realmUrl}/protocol/openid-connect/token`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: "Basic " + Buffer.from(`${encodeURIComponent(t.client_id)}:${encodeURIComponent(t.client_secret)}`).toString("base64"),
    },
    body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: tokens.refresh_token }),
  });
  const refreshed = await refreshResponse.json();
  check(refreshResponse.status === 200 && refreshed.access_token, "updateToken(): refresh at {url}/realms/{realm}/protocol/openid-connect/token", String(refreshResponse.status));
  report.keycloak_js_refresh_response = Object.keys(refreshed).sort();
  // The URLs keycloak-js builds without discovery must all be served.
  const built = {
    authorize: `${realmUrl}/protocol/openid-connect/auth`,
    token: `${realmUrl}/protocol/openid-connect/token`,
    logout: `${realmUrl}/protocol/openid-connect/logout`,
    userinfo: `${realmUrl}/protocol/openid-connect/userinfo`,
    checkSessionIframe: `${realmUrl}/protocol/openid-connect/login-status-iframe.html`,
    thirdPartyCookiesIframe: `${realmUrl}/protocol/openid-connect/3p-cookies/step1.html`,
  };
  report.keycloak_js_urls = {};
  for (const [name, url] of Object.entries(built)) {
    const status = (await fetch(url, { redirect: "manual" })).status;
    report.keycloak_js_urls[name] = status;
  }
  check(meta.authorization_endpoint === built.authorize && meta.token_endpoint === built.token && meta.end_session_endpoint === built.logout && meta.userinfo_endpoint === built.userinfo, "discovered endpoints are the URLs keycloak-js builds");

  // ── back to openid-client: refresh, revoke, end session ───────────────
  const again = await client.refreshTokenGrant(config, refreshed.refresh_token);
  check(!!again.access_token, "refreshTokenGrant()");
  await client.tokenRevocation(config, again.refresh_token, { token_type_hint: "refresh_token" });
  let dead = false;
  try {
    await client.refreshTokenGrant(config, again.refresh_token);
  } catch {
    dead = true;
  }
  check(dead, "tokenRevocation(): the refresh token is dead");
  const endSession = client.buildEndSessionUrl(config, { id_token_hint: tokens.id_token, post_logout_redirect_uri: "https://app.example.test/" });
  check(endSession.toString().startsWith(`${realmUrl}/protocol/openid-connect/logout?`), "buildEndSessionUrl()");
} catch (e) {
  console.error(e);
  check(false, "unexpected error", String(e?.message ?? e));
}

writeFileSync(reportPath, JSON.stringify(report, null, 2));
const failed = results.filter(([ok]) => !ok);
console.log(`  ${results.length - failed.length}/${results.length} passed`);
process.exit(failed.length ? 1 : 0);
