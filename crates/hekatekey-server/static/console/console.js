(() => {
  "use strict";

  const I18N = {
    en: {
      "auth.title": "Sign in to Console",
      "auth.subtitle": "Post-quantum open-source identity & authentication server in Rust.",
      "auth.email": "Email",
      "auth.password": "Password",
      "auth.submit": "Sign in",
      "auth.mfa_help": "Enter the 6-digit authenticator code or a backup code.",
      "auth.mfa_code": "Verification code",
      "auth.verify": "Verify",
      "auth.signout": "Sign out",
      "nav.overview": "Overview",
      "nav.members": "Members & Sessions",
      "nav.clients": "OAuth / OIDC Clients",
      "nav.apikeys": "API Keys",
      "nav.agents": "AI Agents",
      "nav.resources": "Protected Resources",
      "nav.theme": "Hekatekey UI Studio",
      "nav.scim": "SCIM & Audit Log",
      "nav.settings": "Settings",
      "common.refresh": "Refresh",
      "kpi.members": "Members",
      "kpi.clients": "OAuth Clients",
      "kpi.apikeys": "Active API Keys",
      "kpi.agents": "AI Agents",
      "kpi.resources": "Resources",
      "kpi.keys": "Signing Keys",
      "overview.seal": "Root Key Seal & Signing Keys",
      "overview.rotate": "Rotate Keys",
      "overview.unseal": "Unseal",
      "overview.endpoints": "Discovery & Protocol Endpoints",
      "members.invite": "Invite Member",
      "members.send_invite": "Create Invitation",
      "members.heading": "Organization Members",
      "members.invitations": "Open Invitations",
      "members.sessions": "Active Sessions",
      "clients.create": "Register OAuth / OIDC Client",
      "clients.submit": "Create Client",
      "clients.list": "Registered Clients",
      "apikeys.create": "Create Organization API Key",
      "apikeys.submit": "Mint API Key",
      "apikeys.list": "API Keys",
      "agents.list": "Registered AI Agents",
      "agents.help": "Agents are first-class principals with a human sponsor, scope/resource ceilings, DPoP-bound tokens, and an instant kill switch.",
      "resources.create": "Register Protected Resource (RFC 8707)",
      "resources.submit": "Register",
      "resources.list": "Organization Resources",
      "theme.studio": "Hekatekey Hosted UI Studio",
      "theme.save": "Save Theme",
      "theme.refresh_preview": "Refresh Preview",
      "theme.preview": "Live Hosted Page Preview",
      "scim.create": "Mint SCIM 2.0 Provisioning Token",
      "scim.submit": "Mint SCIM Token",
      "audit.heading": "Security Audit Log",
      "settings.heading": "Deployment Settings (Platform Operators)",
      "settings.help": "Every runtime setting lives in Postgres and is validated on write.",
      "settings.save": "Save Settings",
    },
    "pt-BR": {
      "auth.title": "Entrar no Console",
      "auth.subtitle": "Servidor open-source de identidade e autenticação pós-quântica em Rust.",
      "auth.email": "E-mail",
      "auth.password": "Senha",
      "auth.submit": "Entrar",
      "auth.mfa_help": "Informe o código de 6 dígitos do autenticador ou um código de recuperação.",
      "auth.mfa_code": "Código de verificação",
      "auth.verify": "Verificar",
      "auth.signout": "Sair",
      "nav.overview": "Visão Geral",
      "nav.members": "Membros e Sessões",
      "nav.clients": "Clientes OAuth / OIDC",
      "nav.apikeys": "Chaves de API",
      "nav.agents": "Agentes de IA",
      "nav.resources": "Recursos Protegidos",
      "nav.theme": "Estúdio UI Hekatekey",
      "nav.scim": "SCIM e Auditoria",
      "nav.settings": "Configurações",
      "common.refresh": "Atualizar",
      "kpi.members": "Membros",
      "kpi.clients": "Clientes OAuth",
      "kpi.apikeys": "Chaves Ativas",
      "kpi.agents": "Agentes de IA",
      "kpi.resources": "Recursos",
      "kpi.keys": "Chaves de Assinatura",
      "overview.seal": "Selo da Chave Raiz e Assinatura",
      "overview.rotate": "Rotacionar Chaves",
      "overview.unseal": "Desselar",
      "overview.endpoints": "Endpoints de Descoberta e Protocolos",
      "members.invite": "Convidar Membro",
      "members.send_invite": "Criar Convite",
      "members.heading": "Membros da Organização",
      "members.invitations": "Convites Abertos",
      "members.sessions": "Sessões Ativas",
      "clients.create": "Registrar Cliente OAuth / OIDC",
      "clients.submit": "Criar Cliente",
      "clients.list": "Clientes Registrados",
      "apikeys.create": "Criar Chave de API da Organização",
      "apikeys.submit": "Emitir Chave",
      "apikeys.list": "Chaves de API",
      "agents.list": "Agentes de IA Registrados",
      "agents.help": "Agentes são identidades próprias com responsável humano, teto de escopos/recursos, tokens DPoP e kill switch imediato.",
      "resources.create": "Registrar Recurso Protegido (RFC 8707)",
      "resources.submit": "Registrar",
      "resources.list": "Recursos da Organização",
      "theme.studio": "Estúdio de UI Hospedada Hekatekey",
      "theme.save": "Salvar Tema",
      "theme.refresh_preview": "Atualizar Prévia",
      "theme.preview": "Prévia ao Vivo da Página Hospedada",
      "scim.create": "Emitir Token SCIM 2.0",
      "scim.submit": "Emitir Token SCIM",
      "audit.heading": "Log de Auditoria de Segurança",
      "settings.heading": "Configurações da Implantação (Operadores)",
      "settings.help": "Todas as configurações vivem no Postgres e são validadas ao salvar.",
      "settings.save": "Salvar Configurações",
    },
  };

  const state = {
    lang: localStorage.getItem("hk_console_lang") || ((navigator.language || "").startsWith("pt") ? "pt-BR" : "en"),
    theme: localStorage.getItem("hk_console_theme") || "auto",
    tab: "overview",
    me: null,
    mfaChallenge: null,
    auditEvents: [],
  };

  const $ = (id) => document.getElementById(id);

  function t(key) {
    return (I18N[state.lang] && I18N[state.lang][key]) || I18N.en[key] || key;
  }

  function applyI18n() {
    document.documentElement.lang = state.lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = t(el.getAttribute("data-i18n"));
    });
    const nextLang = state.lang === "en" ? "PT-BR" : "EN";
    $("lang-toggle").textContent = nextLang;
    $("auth-lang-toggle").textContent = nextLang;
    updatePageHeader();
  }

  function applyTheme() {
    document.documentElement.setAttribute("data-theme", state.theme);
    const label = state.theme === "dark" ? "Light" : state.theme === "light" ? "Auto" : "Dark";
    $("theme-toggle").textContent = label;
    $("auth-theme-toggle").textContent = `Theme: ${state.theme}`;
  }

  function cycleTheme() {
    state.theme = state.theme === "auto" ? "dark" : state.theme === "dark" ? "light" : "auto";
    localStorage.setItem("hk_console_theme", state.theme);
    applyTheme();
  }

  function toggleLang() {
    state.lang = state.lang === "en" ? "pt-BR" : "en";
    localStorage.setItem("hk_console_lang", state.lang);
    applyI18n();
  }

  function toast(msg, isErr = false) {
    const el = document.createElement("div");
    el.className = isErr ? "ty-toast ty-toast-err" : "ty-toast";
    el.textContent = msg;
    $("toast-region").appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function showSecret(title, value) {
    $("secret-banner-title").textContent = title;
    $("secret-banner-value").textContent = value;
    $("secret-banner").hidden = false;
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({ Accept: "application/json" }, opts.headers || {});
    if (opts.body !== undefined && typeof opts.body !== "string") {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, Object.assign({ credentials: "same-origin" }, opts, { headers }));
    if (res.status === 204) return null;
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch (_) {
      json = null;
    }
    if (!res.ok) {
      const msg = (json && (json.error || json.error_description || json.message)) || text || `HTTP ${res.status}`;
      const err = new Error(msg);
      err.status = res.status;
      err.payload = json;
      throw err;
    }
    return json;
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleString(state.lang);
    } catch (_) {
      return iso;
    }
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(([k, v]) => {
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = v;
        else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
        else if (v !== null && v !== undefined) node.setAttribute(k, String(v));
      });
    }
    (children || []).forEach((c) => {
      if (c === null || c === undefined) return;
      node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return node;
  }

  function renderTable(containerId, headers, rows, emptyText = "No items yet.") {
    const wrap = $(containerId);
    wrap.textContent = "";
    if (!rows.length) {
      wrap.appendChild(el("p", { class: "ty-muted", text: emptyText }));
      return;
    }
    const thead = el("thead", null, [el("tr", null, headers.map((h) => el("th", { text: h })))]);
    const tbody = el("tbody", null, rows.map((cols) => el("tr", null, cols.map((cell) => el("td", null, [cell])))));
    wrap.appendChild(el("table", { class: "ty-table" }, [thead, tbody]));
  }

  function badge(text, tone = "") {
    return el("span", { class: tone ? `ty-badge ty-badge-${tone}` : "ty-badge", text });
  }

  function updatePageHeader() {
    $("page-title").textContent = t(`nav.${state.tab}`);
    $("page-subtitle").textContent = state.me && state.me.organization
      ? `${state.me.organization.name} (${state.me.organization.role})`
      : "";
  }

  function switchTab(tab) {
    state.tab = tab;
    document.querySelectorAll(".ty-nav-item").forEach((b) => {
      b.classList.toggle("is-active", b.dataset.tab === tab);
    });
    document.querySelectorAll(".ty-tab").forEach((s) => {
      s.hidden = s.id !== `tab-${tab}`;
    });
    updatePageHeader();
    loadActiveTab();
  }

  async function boot() {
    applyTheme();
    applyI18n();
    try {
      const me = await api("/auth/me");
      enterApp(me);
    } catch (_) {
      showAuth();
    }
  }

  function showAuth() {
    state.me = null;
    state.mfaChallenge = null;
    $("app-view").hidden = true;
    $("auth-view").hidden = false;
    $("login-form").hidden = false;
    $("mfa-form").hidden = true;
    $("auth-error").hidden = true;
  }

  function enterApp(me) {
    state.me = me;
    $("auth-view").hidden = true;
    $("app-view").hidden = false;
    $("user-email").textContent = me.user.email || me.user.userName || me.user.userId;
    $("user-role").textContent = me.organization.role;

    const sel = $("org-select");
    sel.textContent = "";
    (me.organizations || []).forEach((o) => {
      const opt = el("option", { value: o.organizationId, text: o.name });
      if (o.organizationId === me.organization.organizationId) opt.selected = true;
      sel.appendChild(opt);
    });

    switchTab(state.tab);
  }

  async function loadActiveTab() {
    if (!state.me) return;
    const loaders = {
      overview: loadOverview,
      members: loadMembers,
      clients: loadClients,
      apikeys: loadApiKeys,
      agents: loadAgents,
      resources: loadResources,
      theme: loadThemeStudio,
      scim: loadScimAndAudit,
      settings: loadSettings,
    };
    const fn = loaders[state.tab];
    if (fn) await fn();
  }

  async function loadOverview() {
    const orgId = state.me.organization.organizationId;
    const safe = (p) => p.catch(() => null);
    const [seal, keys, members, clients, apikeys, agents, resources] = await Promise.all([
      safe(api("/admin/seal")),
      safe(api("/auth/signing-keys")),
      safe(api("/organizations/current/members")),
      safe(api(`/admin/organizations/${orgId}/clients`)),
      safe(api("/organizations/current/api-keys")),
      safe(api("/organizations/current/agents")),
      safe(api("/organizations/current/resources")),
    ]);

    $("kpi-members").textContent = members ? members.length : "—";
    $("kpi-clients").textContent = clients ? clients.length : "—";
    $("kpi-apikeys").textContent = apikeys ? apikeys.filter((k) => !k.revokedAt).length : "—";
    $("kpi-agents").textContent = agents ? agents.length : "—";
    $("kpi-resources").textContent = resources ? resources.length : "—";
    $("kpi-keys").textContent = keys ? keys.length : "—";

    const sealBadge = $("seal-badge");
    if (seal) {
      sealBadge.textContent = seal.sealed ? "Sealed" : "Unsealed";
      sealBadge.className = seal.sealed ? "ty-badge ty-badge-warn" : "ty-badge ty-badge-ok";
      $("seal-description").textContent = seal.sealed
        ? "Signing keys are sealed. Provide the unseal passphrase to issue tokens."
        : `Unsealed (${seal.provider || "passphrase"}). Token issuance and signing key rotation are active.`;
      $("unseal-form").hidden = !seal.sealed;
    } else {
      sealBadge.textContent = "Member";
      sealBadge.className = "ty-badge";
      $("seal-description").textContent = "Platform operator role required to inspect or unseal the root key.";
      $("unseal-form").hidden = true;
    }

    renderTable(
      "signing-keys-list",
      ["KID", "Alg", "State", "Activated"],
      (keys || []).map((k) => [
        el("code", { text: k.kid }),
        (k.alg || "").startsWith("ML-DSA")
          ? el("span", { class: "ty-btn-row" }, [k.alg, badge("PQC", "ok")])
          : k.alg,
        badge(k.state, k.state === "active" ? "ok" : "warn"),
        k.activatedAt ? fmtDate(k.activatedAt) : `from ${fmtDate(k.activateAfter)}`,
      ]),
      "No signing keys visible."
    );

    const origin = window.location.origin;
    const ep = $("endpoints-list");
    ep.textContent = "";
    [
      ["OIDC Discovery", `${origin}/.well-known/openid-configuration`],
      ["OAuth Metadata", `${origin}/.well-known/oauth-authorization-server`],
      ["JWKS", `${origin}/.well-known/jwks.json`],
      ["Token Endpoint", `${origin}/oauth/token`],
      ["Authorize", `${origin}/oauth/authorize`],
      ["SCIM 2.0 Base", `${origin}/scim/v2/${orgId}`],
      ["OpenAPI Spec", `${origin}/openapi.json`],
    ].forEach(([k, v]) => {
      ep.appendChild(el("dt", { text: k }));
      ep.appendChild(el("dd", { text: v }));
    });
  }

  async function loadMembers() {
    const orgId = state.me.organization.organizationId;
    const safe = (p) => p.catch(() => []);
    const [members, invites, sessions] = await Promise.all([
      safe(api("/organizations/current/members")),
      safe(api("/organizations/current/invitations")),
      safe(api(`/admin/organizations/${orgId}/sessions`)),
    ]);

    renderTable(
      "members-table",
      ["Email", "Role", "Status", "Joined", "Actions"],
      (members || []).map((m) => {
        const roleSelect = el(
          "select",
          { class: "ty-select ty-select-auto" },
          ["owner", "admin", "member", "viewer"].map((r) => {
            const o = el("option", { value: r, text: r });
            if (r === m.role) o.selected = true;
            return o;
          })
        );
        roleSelect.addEventListener("change", async () => {
          try {
            await api(`/organizations/current/members/${m.userId}`, {
              method: "PATCH",
              body: { role: roleSelect.value },
            });
            toast("Role updated");
            loadMembers();
          } catch (e) {
            toast(e.message, true);
            loadMembers();
          }
        });
        const name = m.email || m.userName || m.userId;
        const removeBtn = el("button", {
          class: "ty-btn ty-btn-danger ty-btn-sm",
          type: "button",
          text: "Remove",
          onclick: async () => {
            if (!confirm(`Remove ${name}?`)) return;
            try {
              await api(`/organizations/current/members/${m.userId}`, { method: "DELETE" });
              toast("Member removed");
              loadMembers();
            } catch (e) {
              toast(e.message, true);
            }
          },
        });
        return [
          name,
          roleSelect,
          badge(m.status, m.status === "active" ? "ok" : "warn"),
          fmtDate(m.joinedAt),
          removeBtn,
        ];
      })
    );

    renderTable(
      "invitations-table",
      ["Email", "Role", "State", "Actions"],
      (invites || []).map((inv) => [
        inv.email,
        badge(inv.role),
        badge(inv.state, inv.state === "pending" ? "ok" : "warn"),
        el("button", {
          class: "ty-btn ty-btn-danger ty-btn-sm",
          type: "button",
          text: "Revoke",
          onclick: async () => {
            try {
              await api(`/organizations/current/invitations/${inv.invitationId}`, { method: "DELETE" });
              toast("Invitation revoked");
              loadMembers();
            } catch (e) {
              toast(e.message, true);
            }
          },
        }),
      ]),
      "No open invitations."
    );

    renderTable(
      "sessions-table",
      ["Session", "IP", "Last Seen", "Actions"],
      (sessions || []).map((s) => [
        el("code", { text: (s.sessionRef || "").slice(0, 14) }),
        s.ipAddress || "—",
        fmtDate(s.lastSeenAt || s.createdAt),
        el("button", {
          class: "ty-btn ty-btn-danger ty-btn-sm",
          type: "button",
          text: "End",
          onclick: async () => {
            try {
              await api(`/admin/organizations/${orgId}/sessions/${s.sessionRef}`, { method: "DELETE" });
              toast("Session revoked");
              loadMembers();
            } catch (e) {
              toast(e.message, true);
            }
          },
        }),
      ]),
      "No active sessions visible."
    );
  }

  async function loadClients() {
    const orgId = state.me.organization.organizationId;
    try {
      const clients = await api(`/admin/organizations/${orgId}/clients`);
      renderTable(
        "clients-table",
        ["Client ID", "Name", "Auth", "Grants", "Actions"],
        (clients || []).map((c) => {
          const meta = c.metadata || {};
          const actions = el("div", { class: "ty-btn-row" }, [
            c.hasSecret
              ? el("button", {
                  class: "ty-btn ty-btn-secondary ty-btn-sm",
                  type: "button",
                  text: "Rotate Secret",
                  onclick: async () => {
                    try {
                      const encodedClientId = encodeURIComponent(c.clientId);
                      const r = await api(`/admin/organizations/${orgId}/clients/${encodedClientId}/rotate-secret`, {
                        method: "POST",
                      });
                      if (r && r.clientSecret) showSecret(`New secret for ${c.clientId}`, r.clientSecret);
                      toast("Client secret rotated");
                    } catch (e) {
                      toast(e.message, true);
                    }
                  },
                })
              : null,
            el("button", {
              class: "ty-btn ty-btn-danger ty-btn-sm",
              type: "button",
              text: "Delete",
              onclick: async () => {
                if (!confirm(`Delete OAuth client ${c.clientId}?`)) return;
                try {
                  await api(`/admin/organizations/${orgId}/clients/${encodeURIComponent(c.clientId)}`, { method: "DELETE" });
                  toast("Client deleted");
                  loadClients();
                } catch (e) {
                  toast(e.message, true);
                }
              },
            }),
          ]);
          return [
            el("code", { text: c.clientId }),
            meta.client_name || "—",
            meta.token_endpoint_auth_method || "client_secret_basic",
            (meta.grant_types || []).join(", "),
            actions,
          ];
        }),
        "No OAuth / OIDC clients registered."
      );
    } catch (e) {
      renderTable("clients-table", [], [], e.message);
    }
  }

  async function loadApiKeys() {
    try {
      const keys = await api("/organizations/current/api-keys");
      renderTable(
        "apikeys-table",
        ["Name", "Scopes", "Status", "Created", "Actions"],
        (keys || []).map((k) => [
          k.name,
          (k.scopes || []).join(", ") || "—",
          k.revokedAt ? badge("revoked", "danger") : badge("active", "ok"),
          fmtDate(k.createdAt),
          k.revokedAt
            ? "—"
            : el("button", {
                class: "ty-btn ty-btn-danger ty-btn-sm",
                type: "button",
                text: "Revoke",
                onclick: async () => {
                  try {
                    await api(`/organizations/current/api-keys/${k.keyId}`, { method: "DELETE" });
                    toast("API key revoked");
                    loadApiKeys();
                  } catch (e) {
                    toast(e.message, true);
                  }
                },
              }),
        ]),
        "No API keys yet."
      );
    } catch (e) {
      renderTable("apikeys-table", [], [], e.message);
    }
  }

  async function loadAgents() {
    try {
      const agents = await api("/organizations/current/agents");
      renderTable(
        "agents-table",
        ["Name", "Client ID", "Scopes", "DPoP", "Status", "Actions"],
        (agents || []).map((a) => [
          a.name,
          el("code", { text: a.clientId }),
          (a.scopes || []).join(", ") || "—",
          a.dpopBoundAccessTokens ? badge("DPoP", "ok") : badge("Bearer"),
          badge(a.status, a.status === "active" ? "ok" : "danger"),
          a.status === "active"
            ? el("button", {
                class: "ty-btn ty-btn-danger ty-btn-sm",
                type: "button",
                text: "Kill Switch",
                onclick: async () => {
                  if (!confirm(`Disable agent ${a.name}? All its tokens will stop working.`)) return;
                  try {
                    await api(`/organizations/current/agents/${a.agentId}/disable`, {
                      method: "POST",
                      body: { reason: "Disabled from Console" },
                    });
                    toast("Agent disabled");
                    loadAgents();
                  } catch (e) {
                    toast(e.message, true);
                  }
                },
              })
            : "—",
        ]),
        "No AI agents registered yet."
      );
    } catch (e) {
      renderTable("agents-table", [], [], e.message);
    }
  }

  async function loadResources() {
    try {
      const resources = await api("/organizations/current/resources");
      renderTable(
        "resources-table",
        ["Resource URI", "Name", "Created", "Actions"],
        (resources || []).map((r) => [
          el("code", { text: r.resource }),
          r.name,
          fmtDate(r.createdAt),
          el("button", {
            class: "ty-btn ty-btn-danger ty-btn-sm",
            type: "button",
            text: "Unregister",
            onclick: async () => {
              try {
                await api(`/organizations/current/resources?resource=${encodeURIComponent(r.resource)}`, {
                  method: "DELETE",
                });
                toast("Resource unregistered");
                loadResources();
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ]),
        "No protected resources registered."
      );
    } catch (e) {
      renderTable("resources-table", [], [], e.message);
    }
  }

  function currentUiScope() {
    return $("theme-scope").value === "global" ? "global" : state.me.organization.organizationId;
  }

  async function loadThemeStudio() {
    const scope = currentUiScope();
    try {
      const ui = await api(`/admin/ui/${scope}`);
      const th = (ui && ui.theme) || {};
      $("theme-display-name").value = th.displayName || "";
      $("theme-layout").value = th.layout || "centered";
      $("theme-font").value = th.font || "system";
      $("theme-radius").value = th.borderRadius !== undefined && th.borderRadius !== null ? th.borderRadius : "";
      $("theme-primary").value = (th.colors && th.colors.primary) || "";
      $("theme-social-proof").value = th.socialProof || "";
    } catch (e) {
      toast(e.message, true);
    }
    await refreshPreview();
  }

  async function refreshPreview() {
    const scope = currentUiScope();
    const page = $("preview-page").value || "login";
    try {
      const res = await fetch(`/admin/ui/${scope}/preview/${page}`, { credentials: "same-origin" });
      if (!res.ok) throw new Error(`Preview failed (HTTP ${res.status})`);
      const html = await res.text();
      $("preview-frame").srcdoc = html;
    } catch (e) {
      const escaped = String(e && e.message ? e.message : "Preview failed").replace(
        /[&<>"']/g,
        (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[ch]),
      );
      $("preview-frame").srcdoc = `<html><body><p>${escaped}</p></body></html>`;
    }
  }

  async function loadScimAndAudit() {
    const orgId = state.me.organization.organizationId;
    const safe = (p) => p.catch(() => null);
    const [tokens, audit] = await Promise.all([
      safe(api(`/admin/organizations/${orgId}/scim-tokens`)),
      safe(api("/organizations/current/audit-events?limit=60")),
    ]);

    renderTable(
      "scim-table",
      ["Name", "SCIM Base URL", "Status", "Created", "Actions"],
      (tokens || []).map((tk) => [
        tk.name,
        el("code", { text: tk.scimBaseUrl }),
        tk.revokedAt ? badge("revoked", "danger") : badge("active", "ok"),
        fmtDate(tk.createdAt),
        tk.revokedAt
          ? "—"
          : el("button", {
              class: "ty-btn ty-btn-danger ty-btn-sm",
              type: "button",
              text: "Revoke",
              onclick: async () => {
                try {
                  await api(`/admin/organizations/${orgId}/scim-tokens/${tk.tokenId}`, { method: "DELETE" });
                  toast("SCIM token revoked");
                  loadScimAndAudit();
                } catch (e) {
                  toast(e.message, true);
                }
              },
            }),
      ]),
      "No SCIM tokens minted."
    );

    state.auditEvents = (audit && audit.events) || [];
    renderAuditTable();
  }

  function renderAuditTable() {
    const q = ($("audit-filter").value || "").trim().toLowerCase();
    const filtered = q
      ? state.auditEvents.filter((ev) => (ev.eventType || "").toLowerCase().includes(q))
      : state.auditEvents;
    renderTable(
      "audit-table",
      ["Time", "Event", "IP", "Metadata"],
      filtered.map((ev) => [
        fmtDate(ev.createdAt),
        el("code", { text: ev.eventType }),
        ev.ip || "—",
        el("code", { text: JSON.stringify(ev.metadata || {}).slice(0, 90) }),
      ]),
      "No audit events."
    );
  }

  async function loadSettings() {
    try {
      const data = await api("/admin/settings");
      $("settings-version").textContent = `v${data.version}`;
      $("settings-json").value = JSON.stringify(data.settings, null, 2);
      $("settings-json").disabled = false;
    } catch (e) {
      $("settings-version").textContent = "Restricted";
      $("settings-json").value = `Platform operator permissions required (${e.message}).`;
      $("settings-json").disabled = true;
    }
  }

  // Event wiring
  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("auth-error").hidden = true;
    try {
      const res = await api("/auth/login", {
        method: "POST",
        body: { email: $("login-email").value.trim(), password: $("login-password").value },
      });
      if (res && res.mfaRequired && res.challengeToken) {
        state.mfaChallenge = res.challengeToken;
        $("login-form").hidden = true;
        $("mfa-form").hidden = false;
        $("mfa-code").focus();
        return;
      }
      enterApp(res);
    } catch (err) {
      $("auth-error").textContent = err.message;
      $("auth-error").hidden = false;
    }
  });

  $("mfa-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("auth-error").hidden = true;
    try {
      const res = await api("/auth/mfa/verify", {
        method: "POST",
        body: { challengeToken: state.mfaChallenge, code: $("mfa-code").value.trim() },
      });
      enterApp(res);
    } catch (err) {
      $("auth-error").textContent = err.message;
      $("auth-error").hidden = false;
    }
  });

  $("logout-btn").addEventListener("click", async () => {
    await api("/auth/logout", { method: "POST" }).catch(() => null);
    showAuth();
  });

  $("org-select").addEventListener("change", async () => {
    try {
      const me = await api("/auth/switch-organization", {
        method: "POST",
        body: { organizationId: $("org-select").value },
      });
      enterApp(me);
      toast(`Switched to ${me.organization.name}`);
    } catch (e) {
      toast(e.message, true);
    }
  });

  $("new-org-btn").addEventListener("click", () => $("org-dialog").showModal());
  $("cancel-org-btn").addEventListener("click", () => $("org-dialog").close());
  $("create-org-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const me = await api("/organizations", {
        method: "POST",
        body: { name: $("new-org-name").value.trim() },
      });
      $("org-dialog").close();
      $("new-org-name").value = "";
      enterApp(me);
      toast("Organization created");
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.querySelectorAll(".ty-nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  $("refresh-btn").addEventListener("click", loadActiveTab);
  $("lang-toggle").addEventListener("click", toggleLang);
  $("auth-lang-toggle").addEventListener("click", toggleLang);
  $("theme-toggle").addEventListener("click", cycleTheme);
  $("auth-theme-toggle").addEventListener("click", cycleTheme);
  $("secret-banner-close").addEventListener("click", () => { $("secret-banner").hidden = true; });
  $("secret-banner-copy").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("secret-banner-value").textContent || "");
    toast("Copied to clipboard");
  });

  $("unseal-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/admin/unseal", {
        method: "POST",
        body: { passphrase: $("unseal-passphrase").value },
      });
      $("unseal-passphrase").value = "";
      toast("Server unsealed");
      loadOverview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("rotate-key-btn").addEventListener("click", async () => {
    try {
      await api("/auth/signing-keys/rotate", { method: "POST", body: {} });
      toast("New signing keys published. They start to sign when cached key sets have expired.");
      loadOverview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("invite-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/organizations/current/invitations", {
        method: "POST",
        body: { email: $("invite-email").value.trim(), role: $("invite-role").value },
      });
      $("invite-email").value = "";
      if (res && res.token) showSecret("Invitation token", res.token);
      toast("Invitation created");
      loadMembers();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("client-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgId = state.me.organization.organizationId;
    const redirects = $("client-redirects")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const authMethod = $("client-auth").value;
    const grantTypes = redirects.length
      ? ["authorization_code", "refresh_token"]
      : ["client_credentials"];
    const metadata = {
      client_name: $("client-name").value.trim(),
      token_endpoint_auth_method: authMethod,
      grant_types: grantTypes,
      scope: $("client-scopes").value.trim(),
    };
    if (redirects.length) {
      metadata.redirect_uris = redirects;
      metadata.response_types = ["code"];
    }
    try {
      const created = await api(`/admin/organizations/${orgId}/clients`, {
        method: "POST",
        body: metadata,
      });
      $("client-name").value = "";
      if (created && created.clientSecret) {
        showSecret(`Client secret for ${created.clientId}`, created.clientSecret);
      }
      toast(`Client ${created.clientId} created`);
      loadClients();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("apikey-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const scopes = $("apikey-scopes")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      const res = await api("/organizations/current/api-keys", {
        method: "POST",
        body: { name: $("apikey-name").value.trim(), scopes },
      });
      $("apikey-name").value = "";
      $("apikey-scopes").value = "";
      if (res && res.key) showSecret("API key (shown once)", res.key);
      toast("API key minted");
      loadApiKeys();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("resource-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/organizations/current/resources", {
        method: "POST",
        body: { resource: $("resource-url").value.trim(), name: $("resource-name").value.trim() },
      });
      $("resource-url").value = "";
      $("resource-name").value = "";
      toast("Resource registered");
      loadResources();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("theme-scope").addEventListener("change", loadThemeStudio);
  $("preview-page").addEventListener("change", refreshPreview);
  $("theme-preview-btn").addEventListener("click", refreshPreview);

  $("theme-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const scope = currentUiScope();
    const payload = {};
    if ($("theme-display-name").value.trim()) payload.displayName = $("theme-display-name").value.trim();
    if ($("theme-layout").value) payload.layout = $("theme-layout").value;
    if ($("theme-font").value) payload.font = $("theme-font").value;
    if ($("theme-radius").value !== "") payload.borderRadius = Number($("theme-radius").value);
    if ($("theme-primary").value.trim()) payload.colors = { primary: $("theme-primary").value.trim() };
    if ($("theme-social-proof").value.trim()) payload.socialProof = $("theme-social-proof").value.trim();
    try {
      await api(`/admin/ui/${scope}/theme`, { method: "PUT", body: payload });
      toast("Theme updated");
      await refreshPreview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("scim-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgId = state.me.organization.organizationId;
    try {
      const res = await api(`/admin/organizations/${orgId}/scim-tokens`, {
        method: "POST",
        body: { name: $("scim-name").value.trim() },
      });
      $("scim-name").value = "";
      if (res && res.token) showSecret("SCIM 2.0 Bearer Token (shown once)", res.token);
      toast("SCIM token minted");
      loadScimAndAudit();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("audit-filter").addEventListener("input", renderAuditTable);

  $("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const parsed = JSON.parse($("settings-json").value);
      const updated = await api("/admin/settings", { method: "PUT", body: parsed });
      $("settings-version").textContent = `v${updated.version}`;
      toast("Deployment settings saved");
    } catch (err) {
      toast(err.message, true);
    }
  });

  boot();
})();
