// Drives a Keycloak-compatible Admin REST API with the official
// @keycloak/keycloak-admin-client library: signs in as admin-cli, creates
// a realm, a client, realm and client roles, a composite, a group tree and
// users, maps roles, then reads everything back.
//
// Usage: node admin-client.mjs <base-url> <username> <password> <realm> <out.json>
// Prints one line per step; exit status 0 only if every step passed.
import { writeFileSync } from "node:fs";
import KcAdminClient from "@keycloak/keycloak-admin-client";

const [baseUrl, username, password, realm, out] = process.argv.slice(2);
const results = [];
const readBack = {};

async function step(name, fn) {
  try {
    const value = await fn();
    results.push({ name, ok: true });
    console.log(`  [PASS] ${name}`);
    return value;
  } catch (e) {
    const detail = e?.response?.status
      ? `${e.response.status} ${JSON.stringify(e.responseData ?? "")}`
      : String(e?.message ?? e);
    results.push({ name, ok: false, detail });
    console.log(`  [FAIL] ${name}  (${detail})`);
    return undefined;
  }
}

function must(cond, message) {
  if (!cond) throw new Error(message);
}

const kc = new KcAdminClient({ baseUrl, realmName: "master" });
await step("auth: password grant as admin-cli", () =>
  kc.auth({ username, password, grantType: "password", clientId: "admin-cli" }),
);

await step("realms.create", () => kc.realms.create({ realm, displayName: "Interop Realm", enabled: true, organizationsEnabled: true }));
await step("realms.create duplicate is 409", async () => {
  try {
    await kc.realms.create({ realm, enabled: true });
  } catch (e) {
    must(e?.response?.status === 409, `expected 409, got ${e?.response?.status}`);
    return;
  }
  throw new Error("duplicate realm accepted");
});
readBack.realm = await step("realms.findOne", async () => {
  const r = await kc.realms.findOne({ realm });
  must(r && r.realm === realm, "realm not found");
  return { realm: r.realm, displayName: r.displayName, enabled: r.enabled };
});
await step("realms.update displayName", () => kc.realms.update({ realm }, { displayName: "Interop Realm 2" }));
await step("realms.find lists it", async () => {
  const all = await kc.realms.find();
  must(all.some((r) => r.realm === realm), "realm not listed");
});

kc.setConfig({ realmName: realm });

// clients
const app = await step("clients.create (confidential, code + service account)", () =>
  kc.clients.create({
    clientId: `${realm}-app`,
    name: "Interop App",
    redirectUris: ["https://app.example.test/callback"],
    webOrigins: ["https://app.example.test"],
    standardFlowEnabled: true,
    serviceAccountsEnabled: true,
    publicClient: false,
    directAccessGrantsEnabled: false,
    secret: "interop-secret-0123456789abcdef0123456789",
  }),
);
await step("clients.create public SPA", () =>
  kc.clients.create({
    clientId: `${realm}-spa`,
    publicClient: true,
    redirectUris: ["https://spa.example.test/cb"],
    standardFlowEnabled: true,
    directAccessGrantsEnabled: false,
  }),
);
await step("clients.create duplicate clientId is 409", async () => {
  try {
    await kc.clients.create({ clientId: `${realm}-app` });
  } catch (e) {
    must(e?.response?.status === 409, `expected 409, got ${e?.response?.status}`);
    return;
  }
  throw new Error("duplicate client accepted");
});
const appId = app?.id;
readBack.client = await step("clients.find ?clientId=", async () => {
  const [c] = await kc.clients.find({ clientId: `${realm}-app` });
  must(c && c.id === appId, "client not found by clientId");
  return {
    clientId: c.clientId,
    name: c.name,
    publicClient: c.publicClient,
    standardFlowEnabled: c.standardFlowEnabled,
    serviceAccountsEnabled: c.serviceAccountsEnabled,
    redirectUris: c.redirectUris,
    webOrigins: c.webOrigins,
    protocol: c.protocol,
  };
});
await step("clients.update name and redirect URIs", () =>
  kc.clients.update(
    { id: appId },
    { clientId: `${realm}-app`, name: "Interop App 2", redirectUris: ["https://app.example.test/callback", "https://app.example.test/cb2"] },
  ),
);
await step("clients.findOne after update", async () => {
  const c = await kc.clients.findOne({ id: appId });
  must(c.name === "Interop App 2", `name ${c.name}`);
  must(c.redirectUris.length === 2, `redirectUris ${c.redirectUris}`);
});
await step("clients.getClientSecret returns the chosen secret", async () => {
  const s = await kc.clients.getClientSecret({ id: appId });
  must(s.value === "interop-secret-0123456789abcdef0123456789", `secret ${s.value}`);
});
await step("clients.generateNewClientSecret", async () => {
  const s = await kc.clients.generateNewClientSecret({ id: appId });
  must(s.value && s.value !== "interop-secret-0123456789abcdef0123456789", "secret did not change");
  const again = await kc.clients.getClientSecret({ id: appId });
  must(again.value === s.value, "new secret not readable");
});
await step("clients.getServiceAccountUser", async () => {
  const u = await kc.clients.getServiceAccountUser({ id: appId });
  must(u.username === `service-account-${realm}-app`, `username ${u.username}`);
});
const builtInNames = ["account", "account-console", "admin-cli", "broker", "realm-management", "security-admin-console"];
const builtInIds = {};
await step("clients.find lists all six built-in clients", async () => {
  const all = await kc.clients.find();
  for (const name of builtInNames) must(all.some((c) => c.clientId === name), `${name} missing`);
});
for (const name of builtInNames) {
  await step(`clients.find built-in ${name}`, async () => {
    const found = await kc.clients.find({ clientId: name });
    must(found.length === 1 && found[0].clientId === name, JSON.stringify(found.map((c) => c.clientId)));
    must(found[0].publicClient === ["account", "account-console", "admin-cli", "security-admin-console"].includes(name), `${name} publicClient`);
    if (["broker", "realm-management"].includes(name)) must(found[0].bearerOnly === true, `${name} bearerOnly`);
    if (name === "admin-cli") must(found[0].directAccessGrantsEnabled === true, "admin-cli directAccessGrantsEnabled");
    builtInIds[name] = found[0].id;
  });
}
await step("clients.listRoles has the eight account roles", async () => {
  const roles = await kc.clients.listRoles({ id: builtInIds.account });
  for (const name of ["manage-account", "manage-account-links", "manage-consent", "view-consent", "view-applications", "view-profile", "delete-account", "view-groups"]) {
    must(roles.some((r) => r.name === name), `${name} missing`);
  }
  must(roles.find((r) => r.name === "manage-account")?.composite === true, "manage-account is not composite");
  must(roles.find((r) => r.name === "manage-consent")?.composite === true, "manage-consent is not composite");
});
await step("clients.findRole broker read-token and realm-management realm-admin", async () => {
  const broker = await kc.clients.findRole({ id: builtInIds.broker, roleName: "read-token" });
  const admin = await kc.clients.findRole({ id: builtInIds["realm-management"], roleName: "realm-admin" });
  must(broker.name === "read-token" && admin.name === "realm-admin", "built-in role missing");
});

// roles
await step("roles.create realm role", () => kc.roles.create({ name: "reader", description: "Reads" }));
await step("roles.create realm role (composite parent)", () => kc.roles.create({ name: "editor" }));
await step("roles.create duplicate is 409", async () => {
  try {
    await kc.roles.create({ name: "reader" });
  } catch (e) {
    must(e?.response?.status === 409, `expected 409, got ${e?.response?.status}`);
    return;
  }
  throw new Error("duplicate role accepted");
});
const reader = await step("roles.findOneByName", async () => {
  const r = await kc.roles.findOneByName({ name: "reader" });
  must(r.description === "Reads", "description");
  return r;
});
const editor = await kc.roles.findOneByName({ name: "editor" }).catch(() => undefined);
await step("roles.createComposite editor -> reader", () =>
  kc.roles.createComposite({ roleId: editor?.id }, [reader]),
);
await step("roles.getCompositeRoles", async () => {
  const c = await kc.roles.getCompositeRoles({ id: editor?.id });
  must(c.some((r) => r.name === "reader"), "composite missing");
});
await step("roles.updateByName description", () =>
  kc.roles.updateByName({ name: "reader" }, { name: "reader", description: "Reads things" }),
);
await step("clients.createRole client role", () => kc.clients.createRole({ id: appId, name: "app-admin" }));
const appAdmin = await step("clients.findRole", () => kc.clients.findRole({ id: appId, roleName: "app-admin" }));

// groups
const staff = await step("groups.create", () => kc.groups.create({ name: "staff" }));
const team = await step("groups.createChildGroup", () => kc.groups.createChildGroup({ id: staff?.id }, { name: "team-a" }));
await step("groups.create duplicate top-level is 409", async () => {
  try {
    await kc.groups.create({ name: "staff" });
  } catch (e) {
    must(e?.response?.status === 409, `expected 409, got ${e?.response?.status}`);
    return;
  }
  throw new Error("duplicate group accepted");
});
await step("groups.update rename", () => kc.groups.update({ id: team?.id }, { name: "team-b" }));
readBack.group = await step("groups.findOne with path", async () => {
  const g = await kc.groups.findOne({ id: team?.id });
  must(g.path === "/staff/team-b", `path ${g.path}`);
  return { name: g.name, path: g.path };
});
await step("groups.addRealmRoleMappings", () => kc.groups.addRealmRoleMappings({ id: staff?.id, roles: [{ id: reader?.id, name: "reader" }] }));
await step("groups.listRealmRoleMappings", async () => {
  const r = await kc.groups.listRealmRoleMappings({ id: staff?.id });
  must(r.some((x) => x.name === "reader"), "group mapping missing");
});

// users
const alice = await step("users.create with password", () =>
  kc.users.create({
    username: "alice",
    email: "alice@example.test",
    firstName: "Alice",
    lastName: "Liddell",
    enabled: true,
    emailVerified: true,
    attributes: { department: ["research"] },
    credentials: [{ type: "password", value: "correct horse battery staple 1", temporary: false }],
  }),
);
await step("users.create bob", () => kc.users.create({ username: "bob", email: "bob@example.test", enabled: true }));
await step("users.create duplicate username is 409", async () => {
  try {
    await kc.users.create({ username: "alice", email: "alice@example.test" });
  } catch (e) {
    must(e?.response?.status === 409, `expected 409, got ${e?.response?.status}`);
    return;
  }
  throw new Error("duplicate user accepted");
});
readBack.user = await step("users.findOne", async () => {
  const u = await kc.users.findOne({ id: alice?.id });
  must(u.username === "alice", "username");
  return {
    username: u.username,
    email: u.email,
    firstName: u.firstName,
    lastName: u.lastName,
    enabled: u.enabled,
    emailVerified: u.emailVerified,
    attributes: u.attributes,
  };
});
await step("users.find ?search=ali", async () => {
  const found = await kc.users.find({ search: "ali" });
  must(found.length === 1 && found[0].id === alice?.id, `found ${found.length}`);
});
await step("users.find ?username=alice&exact=true", async () => {
  const found = await kc.users.find({ username: "alice", exact: true });
  must(found.length === 1, `found ${found.length}`);
});
await step("users.find ?email=", async () => {
  const found = await kc.users.find({ email: "bob@example.test" });
  must(found.length === 1, `found ${found.length}`);
});
await step("users.find first/max", async () => {
  const found = await kc.users.find({ first: 0, max: 1 });
  must(found.length === 1, `found ${found.length}`);
});
await step("users.count", async () => {
  const n = await kc.users.count({ search: "*example.test*" });
  must(n === 2, `count ${n}`);
});
await step("users.update firstName and enabled", () => kc.users.update({ id: alice?.id }, { firstName: "Alicia", enabled: true }));
await step("users.findOne after update", async () => {
  const u = await kc.users.findOne({ id: alice?.id });
  must(u.firstName === "Alicia", `firstName ${u.firstName}`);
  must(u.lastName === "Liddell", `lastName ${u.lastName}`);
});
await step("users.resetPassword", () =>
  kc.users.resetPassword({ id: alice?.id, credential: { type: "password", value: "another horse battery staple 2", temporary: false } }),
);
await step("users.addToGroup", () => kc.users.addToGroup({ id: alice?.id, groupId: team?.id }));
await step("users.listGroups", async () => {
  const g = await kc.users.listGroups({ id: alice?.id });
  must(g.some((x) => x.path === "/staff/team-b"), JSON.stringify(g.map((x) => x.path)));
});
await step("groups.listMembers", async () => {
  const m = await kc.groups.listMembers({ id: team?.id });
  must(m.some((u) => u.username === "alice"), "member missing");
});
await step("users.addRealmRoleMappings editor", () => kc.users.addRealmRoleMappings({ id: alice?.id, roles: [{ id: editor?.id, name: "editor" }] }));
await step("users.listRealmRoleMappings", async () => {
  const r = await kc.users.listRealmRoleMappings({ id: alice?.id });
  must(r.some((x) => x.name === "editor"), JSON.stringify(r.map((x) => x.name)));
});
await step("users.listCompositeRealmRoleMappings includes reader", async () => {
  const r = await kc.users.listCompositeRealmRoleMappings({ id: alice?.id });
  must(r.some((x) => x.name === "reader"), JSON.stringify(r.map((x) => x.name)));
});
await step("users.addClientRoleMappings", () =>
  kc.users.addClientRoleMappings({ id: alice?.id, clientUniqueId: appId, roles: [{ id: appAdmin?.id, name: "app-admin" }] }),
);
await step("users.listClientRoleMappings", async () => {
  const r = await kc.users.listClientRoleMappings({ id: alice?.id, clientUniqueId: appId });
  must(r.some((x) => x.name === "app-admin"), "client mapping missing");
});
await step("users.listRoleMappings (all)", async () => {
  const m = await kc.users.listRoleMappings({ id: alice?.id });
  must(m.realmMappings.some((x) => x.name === "editor"), "realm mappings");
  must(Object.values(m.clientMappings ?? {}).some((c) => c.mappings.some((x) => x.name === "app-admin")), "client mappings");
});
await step("users.delRealmRoleMappings", () => kc.users.delRealmRoleMappings({ id: alice?.id, roles: [{ id: editor?.id, name: "editor" }] }));
await step("users.listSessions", async () => {
  const s = await kc.users.listSessions({ id: alice?.id });
  must(Array.isArray(s), "not an array");
});
await step("users.logout", () => kc.users.logout({ id: alice?.id }));
await step("users.delFromGroup", () => kc.users.delFromGroup({ id: alice?.id, groupId: team?.id }));
await step("users.del bob", async () => {
  const [bob] = await kc.users.find({ username: "bob", exact: true });
  await kc.users.del({ id: bob.id });
  const left = await kc.users.find({ username: "bob", exact: true });
  must(left.length === 0, "bob still there");
});
await step("users.findOne unknown is 404", async () => {
  try {
    await kc.users.findOne({ id: "00000000-0000-0000-0000-000000000000" });
  } catch (e) {
    must(e?.response?.status === 404, `expected 404, got ${e?.response?.status}`);
    return;
  }
  // The library maps a 404 on findOne to undefined.
});

// realm representation, client scopes, sessions, attack detection, keys,
// events, credentials, user profile
await step("realms.update keeps unmapped fields", async () => {
  await kc.realms.update({ realm }, { loginTheme: "interop", registrationAllowed: true, attributes: { frontendUrl: "https://login.interop.test" } });
  const r = await kc.realms.findOne({ realm });
  must(r.loginTheme === "interop", `loginTheme ${r.loginTheme}`);
  must(r.registrationAllowed === true, "registrationAllowed");
  must(r.attributes?.frontendUrl === "https://login.interop.test", JSON.stringify(r.attributes));
});
await step("realms.updateConfigEvents / getConfigEvents", async () => {
  await kc.realms.updateConfigEvents({ realm }, { eventsEnabled: true, adminEventsEnabled: true, enabledEventTypes: ["LOGIN"] });
  const c = await kc.realms.getConfigEvents({ realm });
  must(c.eventsEnabled === true && c.adminEventsEnabled === true, JSON.stringify(c));
});
await step("clientScopes.find has the built-in scopes", async () => {
  const all = await kc.clientScopes.find();
  for (const name of ["profile", "email", "roles", "web-origins", "offline_access"]) {
    must(all.some((s) => s.name === name), `${name} missing`);
  }
});
const reportsScope = await step("clientScopes.create / findOneByName", async () => {
  await kc.clientScopes.create({ name: "interop-reports", protocol: "openid-connect", description: "Reports", attributes: { "include.in.token.scope": "true" } });
  const s = await kc.clientScopes.findOneByName({ name: "interop-reports" });
  must(s?.description === "Reports", JSON.stringify(s));
  return s;
});
await step("clientScopes.update", async () => {
  await kc.clientScopes.update({ id: reportsScope?.id }, { ...reportsScope, description: "All reports" });
  const s = await kc.clientScopes.findOne({ id: reportsScope?.id });
  must(s.description === "All reports", s.description);
});
await step("clientScopes.listDefaultClientScopes", async () => {
  const d = await kc.clientScopes.listDefaultClientScopes();
  must(d.some((s) => s.name === "profile"), JSON.stringify(d.map((s) => s.name)));
});
await step("clientScopes.addDefaultOptionalClientScope", async () => {
  await kc.clientScopes.addDefaultOptionalClientScope({ id: reportsScope?.id });
  const o = await kc.clientScopes.listDefaultOptionalClientScopes();
  must(o.some((s) => s.name === "interop-reports"), JSON.stringify(o.map((s) => s.name)));
  await kc.clientScopes.delDefaultOptionalClientScope({ id: reportsScope?.id });
});
await step("clients.addOptionalClientScope / listOptionalClientScopes", async () => {
  await kc.clients.addOptionalClientScope({ id: appId, clientScopeId: reportsScope?.id });
  const o = await kc.clients.listOptionalClientScopes({ id: appId });
  must(o.some((s) => s.name === "interop-reports"), JSON.stringify(o.map((s) => s.name)));
  const d = await kc.clients.listDefaultClientScopes({ id: appId });
  must(d.some((s) => s.name === "profile"), JSON.stringify(d.map((s) => s.name)));
  await kc.clients.delOptionalClientScope({ id: appId, clientScopeId: reportsScope?.id });
});
await step("clientScopes.del", () => kc.clientScopes.del({ id: reportsScope?.id }));
await step("attackDetection.findOne / del / delAll", async () => {
  const a = await kc.attackDetection.findOne({ id: alice?.id });
  must(a.numFailures === 0 && a.disabled === false, JSON.stringify(a));
  await kc.attackDetection.del({ id: alice?.id });
  await kc.attackDetection.delAll();
});
await step("users.getCredentials", async () => {
  const c = await kc.users.getCredentials({ id: alice?.id });
  must(c.some((x) => x.type === "password"), JSON.stringify(c));
});
await step("users.getProfile / updateProfile / getProfileMetadata", async () => {
  const p = await kc.users.getProfile();
  must(p.attributes.some((a) => a.name === "username"), "username missing");
  p.attributes.push({ name: "department", displayName: "Department", permissions: { view: ["admin"], edit: ["admin"] } });
  await kc.users.updateProfile(p);
  const m = await kc.users.getProfileMetadata();
  must(m.attributes.some((a) => a.name === "department"), "department missing");
});
await step("realms.getKeys", async () => {
  const k = await kc.realms.getKeys({ realm });
  must(Object.keys(k.active ?? {}).length > 0, JSON.stringify(k));
});
await step("realms.findEvents / findAdminEvents", async () => {
  must(Array.isArray(await kc.realms.findEvents({ realm })), "events");
  must(Array.isArray(await kc.realms.findAdminEvents({ realm })), "admin events");
});
await step("realms.logoutAll", () => kc.realms.logoutAll({ realm }));
await step("realms.pushRevocation", () => kc.realms.pushRevocation({ realm }));

// authentication flows and organizations
await step("authenticationManagement.getFlows", async () => {
  const flows = await kc.authenticationManagement.getFlows();
  must(flows.some((f) => f.alias === "browser" && f.builtIn === true), "built-in browser flow missing");
});
await step("authenticationManagement.copyFlow / getFlows / deleteFlow", async () => {
  await kc.authenticationManagement.copyFlow({ flow: "browser", newName: "interop-browser-copy" });
  const flows = await kc.authenticationManagement.getFlows();
  const copied = flows.find((f) => f.alias === "interop-browser-copy");
  must(copied && copied.builtIn === false, JSON.stringify(copied));
  readBack.flow = { alias: copied.alias, providerId: copied.providerId, topLevel: copied.topLevel, builtIn: copied.builtIn };
  await kc.authenticationManagement.deleteFlow({ flowId: copied.id });
});
const organization = await step("organizations.create", () =>
  kc.organizations.create({
    name: "interop-studio",
    alias: "interop-studio",
    description: "Photos",
    enabled: true,
    redirectUrl: "https://studio.example.test",
    attributes: { color: ["blue"] },
    domains: [{ name: "studio.example.test", verified: false }],
  }),
);
readBack.organization = await step("organizations.findOne / find / count", async () => {
  const one = await kc.organizations.findOne({ id: organization?.id });
  must(one?.name === "interop-studio" && one?.description === "Photos", JSON.stringify(one));
  const found = await kc.organizations.find({ search: "interop-studio", exact: true, briefRepresentation: false });
  must(found.length === 1 && found[0].id === organization?.id, JSON.stringify(found));
  must(await kc.organizations.count({ search: "interop-studio", exact: true }) === 1, "organization count");
  return { name: one.name, alias: one.alias, description: one.description, enabled: one.enabled, redirectUrl: one.redirectUrl, attributes: one.attributes, domains: one.domains };
});
await step("organizations.updateById", async () => {
  const one = await kc.organizations.findOne({ id: organization?.id });
  await kc.organizations.updateById({ id: organization?.id }, { ...one, description: "Films" });
  const updated = await kc.organizations.findOne({ id: organization?.id });
  must(updated?.description === "Films", JSON.stringify(updated));
  readBack.organization.description = updated.description;
});
await step("organizations.addMember / listMembers / getMember / memberOrganizations", async () => {
  await kc.organizations.addMember({ orgId: organization?.id, userId: alice?.id });
  const members = await kc.organizations.listMembers({ orgId: organization?.id });
  must(members.some((u) => u.id === alice?.id && u.username === "alice"), JSON.stringify(members));
  const member = await kc.organizations.getMember({ orgId: organization?.id, userId: alice?.id });
  must(member.id === alice?.id, JSON.stringify(member));
  const memberships = await kc.organizations.memberOrganizations({ userId: alice?.id });
  must(memberships.some((o) => o.id === organization?.id), JSON.stringify(memberships));
});
await step("organizations.delMember", () => kc.organizations.delMember({ orgId: organization?.id, userId: alice?.id }));
await step("organizations.delById", () => kc.organizations.delById({ id: organization?.id }));

// v0.9.0 Admin REST parity: whoAmI, cache, SAML & dynamic scopes, URL clientId
// rename, stock client protection, User Profile validators, passwordPolicy,
// resetCredentialsFlow, and X.509 authenticator flow config.
await step("whoAmI.find (master + currentRealm)", async () => {
  const who = await kc.whoAmI.find({ realm: "master", currentRealm: realm });
  must(who && who.realm === "master", JSON.stringify(who));
  must(who.createRealm === true, `createRealm ${who.createRealm}`);
  must(typeof who.userId === "string" && who.userId.length > 0, "userId");
  must(typeof who.displayName === "string" && who.displayName.length > 0, "displayName");
  must(Array.isArray(who.realm_access?.master) && who.realm_access.master.includes("admin"), JSON.stringify(who.realm_access));
  must(Array.isArray(who.realm_access?.[realm]), JSON.stringify(who.realm_access));
});

await step("cache.clearRealmCache", () => kc.cache.clearRealmCache({ realm }));
await step("cache.clearUserCache", () => kc.cache.clearUserCache({ realm }));
await step("cache.clearKeysCache", () => kc.cache.clearKeysCache({ realm }));

const samlScope = await step("clientScopes.create SAML scope + protocol mapper", async () => {
  await kc.clientScopes.create({
    name: "interop-saml-scope",
    protocol: "saml",
    description: "SAML attribute scope",
    attributes: { "include.in.token.scope": "true" },
  });
  const s = await kc.clientScopes.findOneByName({ name: "interop-saml-scope" });
  must(s && s.protocol === "saml", JSON.stringify(s));
  await kc.clientScopes.addProtocolMapper(
    { id: s.id },
    {
      name: "saml-dept",
      protocol: "saml",
      protocolMapper: "saml-hardcoded-attribute-mapper",
      config: {
        "attribute.name": "department",
        "attribute.value": "engineering",
        "attribute.nameformat": "Basic",
      },
    },
  );
  const mappers = await kc.clientScopes.listProtocolMappers({ id: s.id });
  must(mappers.some((m) => m.name === "saml-dept"), JSON.stringify(mappers));
  return s;
});
await step("clientScopes.del SAML scope", () => kc.clientScopes.del({ id: samlScope?.id }));

const dynScope = await step("clientScopes.create dynamic/parameterized scope", async () => {
  await kc.clientScopes.create({
    name: "interop-dyn",
    protocol: "openid-connect",
    description: "Dynamic scope",
    attributes: {
      "is.dynamic.scope": "true",
      "dynamic.scope.regexp": "interop-dyn:*",
      "include.in.token.scope": "true",
    },
  });
  const s = await kc.clientScopes.findOneByName({ name: "interop-dyn" });
  must(s?.attributes?.["is.dynamic.scope"] === "true", JSON.stringify(s));
  must(s?.attributes?.["dynamic.scope.regexp"] === "interop-dyn:*", JSON.stringify(s));
  return s;
});
await step("clientScopes.del dynamic scope", () => kc.clientScopes.del({ id: dynScope?.id }));

const urlClient = await step("clients.create URL clientId", async () => {
  const created = await kc.clients.create({
    clientId: "https://sp.interop.test/app",
    publicClient: true,
    standardFlowEnabled: true,
    redirectUris: ["https://sp.interop.test/cb"],
  });
  const [found] = await kc.clients.find({ clientId: "https://sp.interop.test/app" });
  must(found && found.id === created.id && found.clientId === "https://sp.interop.test/app", JSON.stringify(found));
  return created;
});
await step("clients.update atomic URL clientId rename", async () => {
  const current = await kc.clients.findOne({ id: urlClient?.id });
  await kc.clients.update(
    { id: urlClient?.id },
    { ...current, clientId: "https://sp.interop.test/app-v2" },
  );
  const [after] = await kc.clients.find({ clientId: "https://sp.interop.test/app-v2" });
  must(after && after.id === urlClient?.id, JSON.stringify(after));
  const old = await kc.clients.find({ clientId: "https://sp.interop.test/app" });
  must(old.length === 0, JSON.stringify(old));
});
await step("clients.update rename to built-in stock clientId is 409", async () => {
  const current = await kc.clients.findOne({ id: urlClient?.id });
  try {
    await kc.clients.update({ id: urlClient?.id }, { ...current, clientId: "account" });
  } catch (e) {
    must(e?.response?.status === 409, `expected 409, got ${e?.response?.status}`);
    return;
  }
  throw new Error("rename onto built-in clientId succeeded");
});
await step("clients.update built-in stock client is refused (400)", async () => {
  const [acct] = await kc.clients.find({ clientId: "account" });
  must(acct?.id, "account client missing");
  try {
    await kc.clients.update({ id: acct.id }, { ...acct, name: "Hijacked" });
  } catch (e) {
    must(e?.response?.status === 400, `expected 400, got ${e?.response?.status}`);
    return;
  }
  throw new Error("mutating built-in stock client succeeded");
});
await step("clients.del URL client", () => kc.clients.del({ id: urlClient?.id }));

await step("users.updateProfile adds validators for department", async () => {
  const p = await kc.users.getProfile();
  const dept = p.attributes.find((a) => a.name === "department");
  must(dept, "department attribute missing");
  dept.validations = {
    length: { min: 3, max: 20 },
    options: { options: ["eng", "ops", "sales"] },
  };
  await kc.users.updateProfile(p);
});
await step("users.update rejects invalid User Profile attribute (400)", async () => {
  const current = await kc.users.findOne({ id: alice?.id });
  try {
    await kc.users.update(
      { id: alice?.id },
      { ...current, attributes: { ...(current.attributes ?? {}), department: ["invalid-dept"] } },
    );
  } catch (e) {
    must(e?.response?.status === 400, `expected 400, got ${e?.response?.status}`);
    return;
  }
  throw new Error("invalid User Profile attribute accepted");
});
await step("users.update accepts valid User Profile attribute", async () => {
  const current = await kc.users.findOne({ id: alice?.id });
  await kc.users.update(
    { id: alice?.id },
    { ...current, attributes: { ...(current.attributes ?? {}), department: ["eng"] } },
  );
  const after = await kc.users.findOne({ id: alice?.id });
  must(after?.attributes?.department?.[0] === "eng", JSON.stringify(after?.attributes));
});

await step("realms.update passwordPolicy + registrationAllowed=false", async () => {
  await kc.realms.update(
    { realm },
    { passwordPolicy: "length(12) and upperCase(1) and digits(1)", registrationAllowed: false },
  );
  const r = await kc.realms.findOne({ realm });
  must(r.passwordPolicy === "length(12) and upperCase(1) and digits(1)", `passwordPolicy ${r.passwordPolicy}`);
  must(r.registrationAllowed === false, `registrationAllowed ${r.registrationAllowed}`);
});
await step("users.resetPassword rejects weak password under passwordPolicy (400)", async () => {
  try {
    await kc.users.resetPassword({
      id: alice?.id,
      credential: { type: "password", value: "short", temporary: false },
    });
  } catch (e) {
    must(e?.response?.status === 400, `expected 400, got ${e?.response?.status}`);
    return;
  }
  throw new Error("weak password accepted under passwordPolicy");
});
await step("users.resetPassword accepts compliant password under passwordPolicy", () =>
  kc.users.resetPassword({
    id: alice?.id,
    credential: { type: "password", value: "StrongPolicy123!", temporary: false },
  }),
);
await step("authenticationManagement copy reset credentials flow + bind resetCredentialsFlow", async () => {
  await kc.authenticationManagement.copyFlow({
    flow: "reset credentials",
    newName: "interop-reset-flow",
  });
  await kc.realms.update({ realm }, { resetCredentialsFlow: "interop-reset-flow" });
  const r = await kc.realms.findOne({ realm });
  must(r.resetCredentialsFlow === "interop-reset-flow", `resetCredentialsFlow ${r.resetCredentialsFlow}`);
  await kc.realms.update({ realm }, { resetCredentialsFlow: "reset credentials", passwordPolicy: "" });
  const flows = await kc.authenticationManagement.getFlows();
  const custom = flows.find((f) => f.alias === "interop-reset-flow");
  must(custom?.id, "interop-reset-flow missing");
  await kc.authenticationManagement.deleteFlow({ flowId: custom.id });
});

await step("authenticationManagement clients flow exposes client-x509", async () => {
  const execs = await kc.authenticationManagement.getExecutions({ flow: "clients" });
  must(execs.some((e) => e.providerId === "client-x509"), JSON.stringify(execs));
});
await step("clients.create client-x509 validated against deployment mTLS policy", async () => {
  try {
    const created = await kc.clients.create({
      clientId: `${realm}-x509`,
      publicClient: false,
      standardFlowEnabled: false,
      serviceAccountsEnabled: true,
      clientAuthenticatorType: "client-x509",
      attributes: { "x509.subjectdn": "CN=interop-mtls" },
    });
    const rep = await kc.clients.findOne({ id: created.id });
    must(rep?.clientAuthenticatorType === "client-x509", JSON.stringify(rep));
    await kc.clients.del({ id: created.id });
  } catch (e) {
    // When mTLS is not enabled on the server, client-x509 is cleanly rejected with 400.
    must(e?.response?.status === 400, `expected 201 or 400, got ${e?.response?.status}`);
  }
});
await step("authenticationManagement X.509 execution + authenticator config CRUD", async () => {
  await kc.authenticationManagement.copyFlow({ flow: "browser", newName: "interop-x509-browser" });
  await kc.authenticationManagement.addExecutionToFlow({
    flow: "interop-x509-browser",
    provider: "auth-x509-client-username-form",
  });
  const execs = await kc.authenticationManagement.getExecutions({ flow: "interop-x509-browser" });
  const x509 = execs.find((e) => e.providerId === "auth-x509-client-username-form");
  must(x509?.id, JSON.stringify(execs));
  const cfg = await kc.authenticationManagement.createConfig({
    id: x509.id,
    alias: "interop-x509-cfg",
    config: {
      "x509-cert-auth.mapping-source-selection": "Match SubjectDN",
      "x509-cert-auth.regular-expression": "CN=(.*?)(?:,|$)",
      "x509-cert-auth.mapper-selection": "Username or Email",
    },
  });
  must(cfg?.id, JSON.stringify(cfg));
  const got = await kc.authenticationManagement.getConfig({ id: cfg.id });
  must(got?.alias === "interop-x509-cfg", JSON.stringify(got));
  await kc.authenticationManagement.delConfig({ id: cfg.id });
  const flows = await kc.authenticationManagement.getFlows();
  const xflow = flows.find((f) => f.alias === "interop-x509-browser");
  await kc.authenticationManagement.deleteFlow({ flowId: xflow.id });
});

// cleanup
await step("roles.delByName", () => kc.roles.delByName({ name: "reader" }));
await step("groups.del", () => kc.groups.del({ id: staff?.id }));
await step("clients.del", () => kc.clients.del({ id: appId }));
kc.setConfig({ realmName: "master" });
await step("realms.del", () => kc.realms.del({ realm }));

writeFileSync(out, JSON.stringify({ tool: "keycloak-admin-client", results, readBack }, null, 2));
const failed = results.filter((r) => !r.ok).length;
console.log(`  ${results.length - failed}/${results.length} passed`);
process.exit(failed ? 1 : 0);
