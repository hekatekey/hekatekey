(() => {
  "use strict";

  const PRESETS = [
    { id: "google", name: "Google", cat: "social", proto: "OIDC", scopes: "openid email profile", pkce: true, verified: "ID token email_verified", note: "Supports Google Workspace hostedDomain and offlineAccess." },
    { id: "github", name: "GitHub", cat: "social", proto: "OAuth 2.0", scopes: "user:email", pkce: true, verified: "Verified email list", note: "Supports GitHub Enterprise Server via baseUrl and apiUrl." },
    { id: "microsoft", name: "Microsoft Entra ID", cat: "enterprise", proto: "OIDC", scopes: "openid email profile", pkce: true, verified: "xms_edov claim", note: "Tenant-scoped (common, organizations, consumers, or tenant UUID/domain)." },
    { id: "apple", name: "Apple", cat: "social", proto: "OIDC", scopes: "openid email name", pkce: false, verified: "ID token email_verified", note: "Uses form_post callback; supports .p8 signing key via teamId and keyId." },
    { id: "amazon", name: "Amazon (LWA)", cat: "social", proto: "OAuth 2.0", scopes: "profile", pkce: true, verified: "Unverified (no auto-link)", note: "Login with Amazon. Never auto-links existing accounts silently." },
    { id: "tiktok", name: "TikTok", cat: "social", proto: "OAuth 2.0", scopes: "user.info.basic", pkce: true, verified: "No email returned", note: "Uses client_key parameter, comma-separated scopes, and PKCE S256." },
    { id: "discord", name: "Discord", cat: "social", proto: "OAuth 2.0", scopes: "identify email", pkce: true, verified: "Profile verified flag", note: "Maps verified to email_verified and derives CDN avatar URL." },
    { id: "govbr", name: "Gov.br", cat: "latam", proto: "OIDC", scopes: "openid email profile govbr_confiabilidades", pkce: true, verified: "ID token email_verified", note: "Brazil Login Unico. Toggle sandbox or set staging issuer for homologacao.", supportsSandbox: true },
    { id: "slack", name: "Slack", cat: "enterprise", proto: "OIDC", scopes: "openid email profile", pkce: true, verified: "ID token email_verified", note: "Sign in with Slack with userInfo enrichment and ok=false error guard." },
    { id: "mercadolivre", name: "Mercado Livre", cat: "latam", proto: "OAuth 2.0", scopes: "", pkce: true, verified: "Unverified (no auto-link)", note: "Mercado Livre / Mercado Pago OAuth 2.0 with PKCE S256." },
    { id: "facebook", name: "Facebook", cat: "social", proto: "OAuth 2.0", scopes: "email", pkce: false, verified: "Unverified (no auto-link)", note: "Supports extra Graph API profileFields; accounts may lack email." },
    { id: "instagram", name: "Instagram", cat: "social", proto: "OAuth 2.0", scopes: "instagram_business_basic", pkce: false, verified: "No email returned", note: "Instagram Graph OAuth 2.0 preset; provisions accounts by username without email." },
    { id: "linkedin", name: "LinkedIn", cat: "social", proto: "OIDC", scopes: "openid email profile", pkce: false, verified: "ID token email_verified", note: "LinkedIn OpenID Connect preset." },
    { id: "gitlab", name: "GitLab", cat: "enterprise", proto: "OAuth 2.0", scopes: "read_user", pkce: true, verified: "confirmed_at (gitlab.com)", note: "Supports self-hosted GitLab via baseUrl and confirmsEmails." },
    { id: "x", name: "X (Twitter)", cat: "social", proto: "OAuth 2.0", scopes: "users.read tweet.read users.email", pkce: true, verified: "confirmed_email", note: "OAuth 2.0 with PKCE S256 and HTTP Basic default auth." },
    { id: "bitbucket", name: "Bitbucket", cat: "enterprise", proto: "OAuth 2.0", scopes: "account email", pkce: false, verified: "Confirmed email list", note: "Atlassian Bitbucket OAuth 2.0." },
    { id: "paypal", name: "PayPal", cat: "social", proto: "OAuth 2.0", scopes: "openid email profile", pkce: false, verified: "Profile email_verified", note: "Supports PayPal sandbox toggle.", supportsSandbox: true },
    { id: "openshift", name: "OpenShift", cat: "enterprise", proto: "OAuth 2.0", scopes: "user:info", pkce: true, verified: "No email returned", note: "Set baseUrl to your OpenShift cluster API endpoint." },
    { id: "stack_overflow", name: "Stack Overflow", cat: "social", proto: "OAuth 2.0", scopes: "", pkce: false, verified: "No email returned", note: "Requires Stack Apps requestKey in settings." },
    { id: "generic_oidc", name: "Generic OIDC", cat: "enterprise", proto: "OIDC", scopes: "openid email profile", pkce: true, verified: "ID token email_verified", note: "Any standard OpenID Connect 1.0 provider with Discovery." },
    { id: "generic_oauth2", name: "Generic OAuth 2.0", cat: "enterprise", proto: "OAuth 2.0", scopes: "", pkce: true, verified: "UserInfo email_verified", note: "Any OAuth 2.0 server with a JSON UserInfo endpoint and custom claim paths." },
  ];

  const DEFAULT_GENERIC_PRESET = PRESETS.find((p) => p.id === "generic_oidc") || PRESETS[0];

  const I18N = {
    en: {
      "auth.title": "Sign in to Console",
      "auth.subtitle": "Post-quantum open-source identity and authentication server in Rust.",
      "auth.email": "Email",
      "auth.password": "Password",
      "auth.submit": "Sign in",
      "auth.mfa_help": "Enter the 6-digit authenticator code or a backup code.",
      "auth.mfa_code": "Verification code",
      "auth.verify": "Verify",
      "auth.signout": "Sign out",
      "common.quick_jump": "Quick jump...",
      "common.refresh": "Refresh",
      "group.workspace": "Workspace",
      "group.applications": "Applications",
      "group.authentication": "Authentication",
      "group.directory": "Directory & Branding",
      "group.platform": "Platform",
      "nav.overview": "Overview",
      "nav.tenants": "Tenants & Apps",
      "nav.clients": "Applications",
      "nav.apikeys": "API Keys",
      "nav.agents": "AI Agents",
      "nav.resources": "Protected Resources",
      "nav.connections": "Identity Providers",
      "nav.security": "Security & MFA",
      "nav.members": "Members & Sessions",
      "nav.theme": "UI Studio",
      "nav.scim": "SCIM & Audit Log",
      "nav.settings": "Settings",
      "kpi.tenants": "Tenants",
      "kpi.clients": "OAuth Apps",
      "kpi.idps": "Identity Providers",
      "kpi.members": "Members",
      "kpi.apikeys": "Active API Keys",
      "kpi.agents": "AI Agents",
      "kpi.resources": "Resources",
      "kpi.keys": "Signing Keys",
      "overview.seal": "Root Key Seal & Signing Keys",
      "overview.rotate": "Rotate Keys",
      "overview.unseal": "Unseal",
      "overview.endpoints": "Discovery & Protocol Endpoints",
      "overview.tenants_heading": "Active Tenants & Quick Switch",
      "overview.tenants_help": "Switch tenant context or inspect every registered application and social connection per tenant.",
      "overview.open_directory": "Open Tenants Directory",
      "tenants.identity": "Current Tenant Identity & Realm Slug",
      "tenants.save_identity": "Save Tenant Identity",
      "tenants.create_new": "Create Another Tenant",
      "tenants.surfaces": "Hosted Tenant Surfaces",
      "tenants.all_heading": "Your Multi-Tenant Organizations",
      "tenants.all_help": "Each tenant isolates its own applications, users, sessions, social connections, and hosted branding.",
      "tenants.apps_heading": "Applications & Connections in Current Tenant",
      "tenants.apps_help": "Unified inventory of OAuth/OIDC apps, SAML 2.0 service providers, AI agents, and enabled identity providers.",
      "clients.list": "Applications",
      "clients.new": "+ New Application",
      "clients.create": "Register OAuth / OIDC Application",
      "clients.submit": "Create Application",
      "saml_sp.heading": "SAML 2.0 Service Providers",
      "connections.configured": "Configured OIDC & Social Identity Providers",
      "connections.gallery": "Built-In Provider Presets (21 Native Integrations)",
      "connections.saml": "Enterprise SAML 2.0 Identity Providers",
      "security.tenant_policy": "Tenant Authentication & Password Policy",
      "security.global_mfa": "Global MFA, Passkeys (WebAuthn) & DPoP",
      "security.ssf": "Shared Signals (SSF / CAEP) Streams",
      "members.invite": "Invite Member",
      "members.send_invite": "Create Invitation",
      "members.heading": "Organization Members",
      "members.invitations": "Open Invitations",
      "members.sessions": "Active Sessions",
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
      "posture.heading": "Deployment Posture",
      "settings.heading": "Deployment Settings (Advanced JSON)",
      "settings.help": "Every runtime setting lives in storage and is validated strictly on write.",
      "settings.save": "Save Settings",
    },
    "pt-BR": {
      "auth.title": "Entrar no Console",
      "auth.subtitle": "Servidor open-source de identidade e autenticacao pos-quantica em Rust.",
      "auth.email": "E-mail",
      "auth.password": "Senha",
      "auth.submit": "Entrar",
      "auth.mfa_help": "Informe o codigo de 6 digitos do autenticador ou um codigo de recuperacao.",
      "auth.mfa_code": "Codigo de verificacao",
      "auth.verify": "Verificar",
      "auth.signout": "Sair",
      "common.quick_jump": "Ir rapido...",
      "common.refresh": "Atualizar",
      "group.workspace": "Workspace",
      "group.applications": "Aplicacoes",
      "group.authentication": "Autenticacao",
      "group.directory": "Diretorio e Marca",
      "group.platform": "Plataforma",
      "nav.overview": "Visao Geral",
      "nav.tenants": "Tenants e Apps",
      "nav.clients": "Aplicacoes",
      "nav.apikeys": "Chaves de API",
      "nav.agents": "Agentes de IA",
      "nav.resources": "Recursos Protegidos",
      "nav.connections": "Provedores (IdPs)",
      "nav.security": "Seguranca e MFA",
      "nav.members": "Membros e Sessoes",
      "nav.theme": "Estudio UI",
      "nav.scim": "SCIM e Auditoria",
      "nav.settings": "Configuracoes",
      "kpi.tenants": "Tenants",
      "kpi.clients": "Apps OAuth",
      "kpi.idps": "Provedores",
      "kpi.members": "Membros",
      "kpi.apikeys": "Chaves Ativas",
      "kpi.agents": "Agentes de IA",
      "kpi.resources": "Recursos",
      "kpi.keys": "Chaves de Assinatura",
      "overview.seal": "Selo da Chave Raiz e Assinatura",
      "overview.rotate": "Rotacionar Chaves",
      "overview.unseal": "Desselar",
      "overview.endpoints": "Endpoints de Descoberta e Protocolos",
      "overview.tenants_heading": "Tenants Ativos e Troca Rapida",
      "overview.tenants_help": "Alterne o contexto de tenant ou inspecione todas as aplicacoes e conexoes sociais por tenant.",
      "overview.open_directory": "Abrir Diretorio de Tenants",
      "tenants.identity": "Identidade do Tenant e Slug do Realm",
      "tenants.save_identity": "Salvar Tenant",
      "tenants.create_new": "Criar Novo Tenant",
      "tenants.surfaces": "Superficies Hospedadas do Tenant",
      "tenants.all_heading": "Suas Organizacoes Multi-Tenant",
      "tenants.all_help": "Cada tenant isola suas proprias aplicacoes, usuarios, sessoes, conexoes sociais e tema.",
      "tenants.apps_heading": "Aplicacoes e Conexoes no Tenant Atual",
      "tenants.apps_help": "Inventario unificado de apps OAuth/OIDC, SPs SAML 2.0, agentes de IA e provedores de identidade.",
      "clients.list": "Aplicacoes",
      "clients.new": "+ Nova Aplicacao",
      "clients.create": "Registrar Aplicacao OAuth / OIDC",
      "clients.submit": "Criar Aplicacao",
      "saml_sp.heading": "Provedores de Servico SAML 2.0",
      "connections.configured": "Provedores OIDC e Sociais Configurados",
      "connections.gallery": "Presets Nativos (21 Integracoes Integradas)",
      "connections.saml": "Provedores de Identidade SAML 2.0 Corporativos",
      "security.tenant_policy": "Politica de Autenticacao e Senha do Tenant",
      "security.global_mfa": "MFA Global, Passkeys (WebAuthn) e DPoP",
      "security.ssf": "Streams de Shared Signals (SSF / CAEP)",
      "members.invite": "Convidar Membro",
      "members.send_invite": "Criar Convite",
      "members.heading": "Membros da Organizacao",
      "members.invitations": "Convites Abertos",
      "members.sessions": "Sessoes Ativas",
      "apikeys.create": "Criar Chave de API da Organizacao",
      "apikeys.submit": "Emitir Chave",
      "apikeys.list": "Chaves de API",
      "agents.list": "Agentes de IA Registrados",
      "agents.help": "Agentes sao identidades proprias com responsavel humano, teto de escopos/recursos, tokens DPoP e kill switch imediato.",
      "resources.create": "Registrar Recurso Protegido (RFC 8707)",
      "resources.submit": "Registrar",
      "resources.list": "Recursos da Organizacao",
      "theme.studio": "Estudio de UI Hospedada Hekatekey",
      "theme.save": "Salvar Tema",
      "theme.refresh_preview": "Atualizar Previa",
      "theme.preview": "Previa ao Vivo da Pagina Hospedada",
      "scim.create": "Emitir Token SCIM 2.0",
      "scim.submit": "Emitir Token SCIM",
      "audit.heading": "Log de Auditoria de Seguranca",
      "posture.heading": "Postura da Implantacao",
      "settings.heading": "Configuracoes da Implantacao (JSON Avancado)",
      "settings.help": "Todas as configuracoes vivem no banco e sao validadas ao salvar.",
      "settings.save": "Salvar Configuracoes",
    },
  };

  const state = {
    lang: localStorage.getItem("hk_console_lang") || ((navigator.language || "").startsWith("pt") ? "pt-BR" : "en"),
    theme: localStorage.getItem("hk_console_theme") || "auto",
    tab: "overview",
    me: null,
    mfaChallenge: null,
    clients: [],
    clientFilter: "all",
    idps: [],
    samlIdps: [],
    samlClients: [],
    presetCategory: "all",
    members: [],
    auditEvents: [],
    globalSettings: null,
    orgOverrides: null,
  };

  const $ = (id) => document.getElementById(id);

  function t(key) {
    return (I18N[state.lang] && I18N[state.lang][key]) || I18N.en[key] || key;
  }

  function applyI18n() {
    document.documentElement.lang = state.lang;
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      node.textContent = t(node.getAttribute("data-i18n"));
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
    const node = document.createElement("div");
    node.className = isErr ? "ty-toast ty-toast-err" : "ty-toast";
    node.textContent = msg;
    $("toast-region").appendChild(node);
    setTimeout(() => node.remove(), 4200);
  }

  async function copyText(text, label = "Copied to clipboard") {
    try {
      await navigator.clipboard.writeText(text);
      toast(label);
    } catch (_) {
      toast("Clipboard permission denied", true);
    }
  }

  function showSecret(title, value) {
    $("secret-banner-title").textContent = title;
    $("secret-banner-value").textContent = value;
    $("secret-banner").hidden = false;
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({ Accept: "application/json" }, opts.headers || {});
    const req = Object.assign({ credentials: "same-origin" }, opts, { headers });
    if (req.body !== undefined && typeof req.body !== "string") {
      headers["Content-Type"] = "application/json";
      req.body = JSON.stringify(req.body);
    }
    const res = await fetch(path, req);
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
    if (!iso) return "-";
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
        else if (k === "value") node.value = v;
        else if (k === "checked") node.checked = Boolean(v);
        else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
        else if (v !== null && v !== undefined && v !== false) node.setAttribute(k, v === true ? "" : String(v));
      });
    }
    (children || []).forEach((c) => {
      if (c === null || c === undefined) return;
      node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return node;
  }

  function badge(text, tone = "") {
    return el("span", { class: tone ? `ty-badge ty-badge-${tone}` : "ty-badge", text });
  }

  function renderTable(containerId, headers, rows, emptyText = "No items yet.") {
    const wrap = $(containerId);
    wrap.textContent = "";
    if (!rows.length) {
      wrap.appendChild(el("p", { class: "ty-muted ty-mb-0", text: emptyText }));
      return;
    }
    const thead = el("thead", null, [el("tr", null, headers.map((h) => el("th", { text: h })))]);
    const tbody = el("tbody", null, rows.map((cols) => el("tr", null, cols.map((cell) => el("td", null, [cell])))));
    wrap.appendChild(el("table", { class: "ty-table" }, [thead, tbody]));
  }

  function renderKv(container, pairs) {
    container.textContent = "";
    pairs.forEach(([k, v]) => {
      container.appendChild(el("dt", { text: k }));
      container.appendChild(
        el("dd", null, [
          el("span", { text: v }),
          el("button", {
            class: "ty-btn ty-btn-ghost ty-btn-sm",
            type: "button",
            text: "Copy",
            onclick: () => copyText(v, `Copied ${k}`),
          }),
        ])
      );
    });
  }

  // Slide-over Drawer
  function openDrawer(kicker, title, contentNodes) {
    $("drawer-kicker").textContent = kicker;
    $("drawer-title").textContent = title;
    const body = $("drawer-body");
    body.textContent = "";
    (contentNodes || []).forEach((n) => n && body.appendChild(n));
    $("drawer-backdrop").hidden = false;
    $("inspector-drawer").hidden = false;
    $("drawer-close-btn").focus();
  }

  function closeDrawer() {
    $("drawer-backdrop").hidden = true;
    $("inspector-drawer").hidden = true;
  }

  // Command Palette
  function openCmdPalette() {
    const dlg = $("cmd-dialog");
    if (!dlg.open) dlg.showModal();
    $("cmd-input").value = "";
    renderCmdResults("");
    $("cmd-input").focus();
  }

  function renderCmdResults(rawQuery) {
    const q = (rawQuery || "").trim().toLowerCase();
    const items = [];

    const tabs = [
      ["overview", "Workspace"],
      ["tenants", "Workspace"],
      ["clients", "Applications"],
      ["apikeys", "Applications"],
      ["agents", "Applications"],
      ["resources", "Applications"],
      ["connections", "Authentication"],
      ["security", "Authentication"],
      ["members", "Directory"],
      ["theme", "Branding"],
      ["scim", "Operations"],
      ["settings", "Platform"],
    ];
    tabs.forEach(([id, group]) => {
      items.push({
        label: t(`nav.${id}`),
        sub: group,
        search: `${id} ${t(`nav.${id}`)} ${group}`.toLowerCase(),
        run: () => switchTab(id),
      });
    });

    if (state.me && state.me.organizations) {
      state.me.organizations.forEach((org) => {
        items.push({
          label: `Switch tenant: ${org.name}`,
          sub: org.role,
          search: `tenant org switch ${org.name} ${org.organizationId}`.toLowerCase(),
          run: () => switchOrganization(org.organizationId),
        });
      });
    }

    (state.clients || []).forEach((c) => {
      const name = (c.metadata && c.metadata.client_name) || c.clientId;
      items.push({
        label: `App: ${name}`,
        sub: c.clientId,
        search: `app client quickstart ${name} ${c.clientId}`.toLowerCase(),
        run: () => {
          switchTab("clients");
          openClientDrawer(c);
        },
      });
    });

    PRESETS.forEach((p) => {
      items.push({
        label: `Add provider: ${p.name}`,
        sub: p.proto,
        search: `idp provider social connect ${p.id} ${p.name} ${p.proto}`.toLowerCase(),
        run: () => {
          switchTab("connections");
          openIdpDrawer(p, null);
        },
      });
    });

    const filtered = q ? items.filter((it) => it.search.includes(q)) : items.slice(0, 14);
    const box = $("cmd-results");
    box.textContent = "";
    if (!filtered.length) {
      box.appendChild(el("p", { class: "ty-muted", text: "No matching destinations." }));
      return;
    }
    filtered.slice(0, 20).forEach((it) => {
      box.appendChild(
        el(
          "button",
          {
            class: "ty-cmd-item",
            type: "button",
            role: "option",
            onclick: () => {
              $("cmd-dialog").close();
              it.run();
            },
          },
          [el("span", { text: it.label }), el("span", { class: "ty-cmd-item-sub", text: it.sub })]
        )
      );
    });
  }

  function updatePageHeader() {
    const title = t(`nav.${state.tab}`);
    $("page-title").textContent = title;
    $("crumb-section").textContent = title;
    if (state.me && state.me.organization) {
      $("crumb-tenant").textContent = state.me.organization.name;
      $("page-subtitle").textContent = `${state.me.organization.name} (${state.me.organization.role}) - ${state.me.organization.organizationId}`;
    } else {
      $("crumb-tenant").textContent = "";
      $("page-subtitle").textContent = "";
    }
  }

  function switchTab(tab) {
    state.tab = tab;
    closeDrawer();
    document.querySelectorAll(".ty-nav-item").forEach((b) => {
      b.classList.toggle("is-active", b.dataset.tab === tab);
    });
    document.querySelectorAll(".ty-tab").forEach((s) => {
      s.hidden = s.id !== `tab-${tab}`;
    });
    updatePageHeader();
    loadActiveTab();
  }

  async function switchOrganization(organizationId) {
    if (!organizationId) return;
    try {
      const me = await api("/auth/switch-organization", {
        method: "POST",
        body: { organizationId },
      });
      enterApp(me);
      toast(`Switched to ${me.organization.name}`);
    } catch (e) {
      toast(e.message, true);
    }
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
    closeDrawer();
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
      const opt = el("option", { value: o.organizationId, text: `${o.name} (${o.role})` });
      if (o.organizationId === me.organization.organizationId) opt.selected = true;
      sel.appendChild(opt);
    });

    switchTab(state.tab);
  }

  async function loadActiveTab() {
    if (!state.me) return;
    const loaders = {
      overview: loadOverview,
      tenants: loadTenants,
      clients: loadClients,
      connections: loadConnections,
      security: loadSecurity,
      members: loadMembers,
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

  // ── Overview ────────────────────────────────────────────────────────────

  async function loadOverview() {
    const orgId = state.me.organization.organizationId;
    const safe = (p) => p.catch(() => null);
    const [seal, keys, members, clients, idps, samlIdps, apikeys, agents, resources] = await Promise.all([
      safe(api("/admin/seal")),
      safe(api("/auth/signing-keys")),
      safe(api("/organizations/current/members")),
      safe(api(`/admin/organizations/${orgId}/clients`)),
      safe(api("/organizations/current/identity-providers")),
      safe(api("/organizations/current/saml/providers")),
      safe(api("/organizations/current/api-keys")),
      safe(api("/organizations/current/agents")),
      safe(api("/organizations/current/resources")),
    ]);

    if (clients) state.clients = clients;
    if (idps) state.idps = idps;

    const idpCount = (idps ? idps.length : 0) + (samlIdps ? samlIdps.length : 0);
    $("kpi-tenants").textContent = (state.me.organizations || []).length;
    $("kpi-clients").textContent = clients ? clients.length : "-";
    $("kpi-idps").textContent = idps || samlIdps ? idpCount : "-";
    $("kpi-members").textContent = members ? members.length : "-";
    $("kpi-apikeys").textContent = apikeys ? apikeys.filter((k) => !k.revokedAt).length : "-";
    $("kpi-agents").textContent = agents ? agents.length : "-";
    $("kpi-resources").textContent = resources ? resources.length : "-";
    $("kpi-keys").textContent = keys ? keys.length : "-";

    const sealBadge = $("seal-badge");
    if (seal) {
      sealBadge.textContent = seal.sealed ? "Sealed" : "Unsealed";
      sealBadge.className = seal.sealed ? "ty-badge ty-badge-warn" : "ty-badge ty-badge-ok";
      $("seal-description").textContent = seal.sealed
        ? "Signing keys are sealed. Provide the unseal passphrase to issue tokens."
        : `Unsealed (${seal.provider || "passphrase"}). Token issuance and signing key rotation are active.`;
      $("unseal-form").hidden = !seal.sealed;
    } else {
      sealBadge.textContent = state.me.organization.role;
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
    renderKv($("endpoints-list"), [
      ["OIDC Discovery", `${origin}/.well-known/openid-configuration`],
      ["JWKS", `${origin}/.well-known/jwks.json`],
      ["Authorize", `${origin}/oauth/authorize`],
      ["Token", `${origin}/oauth/token`],
      ["SCIM 2.0", `${origin}/scim/v2/${orgId}`],
      ["SAML IdP Meta", `${origin}/saml/${orgId}/idp/metadata`],
      ["OpenAPI", `${origin}/openapi.json`],
    ]);

    renderTenantCards($("overview-tenants-grid"), true);
  }

  function renderTenantCards(container, compact) {
    container.textContent = "";
    const orgs = state.me.organizations || [];
    const currentId = state.me.organization.organizationId;
    if (!orgs.length) {
      container.appendChild(el("p", { class: "ty-muted ty-mb-0", text: "No organizations available." }));
      return;
    }
    orgs.forEach((o) => {
      const isCurrent = o.organizationId === currentId;
      container.appendChild(
        el("article", { class: isCurrent ? "ty-tile is-current" : "ty-tile" }, [
          el("div", { class: "ty-tile-head" }, [
            el("h3", { class: "ty-tile-title", text: o.name }),
            badge(isCurrent ? "Active" : o.role, isCurrent ? "ok" : ""),
          ]),
          el("div", { class: "ty-tile-meta", text: o.organizationId }),
          el("p", { class: "ty-tile-desc", text: `Role: ${o.role} / Timezone: ${o.timezone || "UTC"}` }),
          el("div", { class: "ty-tile-foot" }, [
            isCurrent
              ? el("button", {
                  class: "ty-btn ty-btn-secondary ty-btn-sm",
                  type: "button",
                  text: compact ? "Inspect Apps" : "Open Applications",
                  onclick: () => switchTab("clients"),
                })
              : el("button", {
                  class: "ty-btn ty-btn-primary ty-btn-sm",
                  type: "button",
                  text: "Switch to Tenant",
                  onclick: () => switchOrganization(o.organizationId),
                }),
            isCurrent
              ? el("button", {
                  class: "ty-btn ty-btn-ghost ty-btn-sm",
                  type: "button",
                  text: "Providers",
                  onclick: () => switchTab("connections"),
                })
              : null,
          ]),
        ])
      );
    });
  }

  // ── Multi-Tenant Workspace & Apps Directory ─────────────────────────────

  async function loadTenants() {
    const org = state.me.organization;
    const orgId = org.organizationId;
    $("tenant-role-badge").textContent = org.role;
    $("tenant-name-input").value = org.name || "";

    const safe = (p) => p.catch(() => null);
    const [clients, samlClients, idps, samlIdps, agents, orgSettings] = await Promise.all([
      safe(api(`/admin/organizations/${orgId}/clients`)),
      safe(api("/organizations/current/saml/clients")),
      safe(api("/organizations/current/identity-providers")),
      safe(api("/organizations/current/saml/providers")),
      safe(api("/organizations/current/agents")),
      safe(api(`/admin/organizations/${orgId}/settings`)),
    ]);

    if (clients) state.clients = clients;
    if (idps) state.idps = idps;
    if (samlClients) state.samlClients = samlClients;
    if (samlIdps) state.samlIdps = samlIdps;

    const origin = window.location.origin;
    const customDomain = orgSettings && orgSettings.overrides && orgSettings.overrides.customDomain;
    renderKv($("tenant-surfaces-list"), [
      ["Tenant ID", orgId],
      ["Custom Domain", customDomain || "Not configured (set in Security & MFA)"],
      ["Broker Callback", `${origin}/auth/broker/${orgId}/{alias}/callback`],
      ["SAML SP Metadata", `${origin}/saml/${orgId}/metadata`],
      ["SAML IdP Metadata", `${origin}/saml/${orgId}/idp/metadata`],
      ["SCIM 2.0 Base", `${origin}/scim/v2/${orgId}`],
    ]);

    renderTenantCards($("tenants-directory-grid"), false);

    const inv = $("tenant-apps-inventory");
    inv.textContent = "";
    const tiles = [];

    (clients || []).forEach((c) => {
      const kind = classifyClient(c);
      const name = (c.metadata && c.metadata.client_name) || c.clientId;
      tiles.push(
        el("article", { class: "ty-tile" }, [
          el("div", { class: "ty-tile-head" }, [
            el("h3", { class: "ty-tile-title", text: name }),
            badge(kind.label, "ok"),
          ]),
          el("div", { class: "ty-tile-meta", text: c.clientId }),
          el("p", { class: "ty-tile-desc", text: `Auth: ${(c.metadata && c.metadata.token_endpoint_auth_method) || "client_secret_basic"}` }),
          el("div", { class: "ty-tile-foot" }, [
            badge("OAuth / OIDC"),
            el("button", {
              class: "ty-btn ty-btn-secondary ty-btn-sm",
              type: "button",
              text: "Quickstart",
              onclick: () => openClientDrawer(c),
            }),
          ]),
        ])
      );
    });

    (samlClients || []).forEach((sc) => {
      tiles.push(
        el("article", { class: "ty-tile" }, [
          el("div", { class: "ty-tile-head" }, [
            el("h3", { class: "ty-tile-title", text: sc.entityId }),
            badge(sc.enabled ? "Enabled" : "Disabled", sc.enabled ? "ok" : "warn"),
          ]),
          el("div", { class: "ty-tile-meta", text: sc.acsUrl }),
          el("div", { class: "ty-tile-foot" }, [
            badge("SAML 2.0 SP"),
            el("button", {
              class: "ty-btn ty-btn-ghost ty-btn-sm",
              type: "button",
              text: "Manage",
              onclick: () => switchTab("clients"),
            }),
          ]),
        ])
      );
    });

    (agents || []).forEach((a) => {
      tiles.push(
        el("article", { class: "ty-tile" }, [
          el("div", { class: "ty-tile-head" }, [
            el("h3", { class: "ty-tile-title", text: a.name }),
            badge(a.status, a.status === "active" ? "ok" : "danger"),
          ]),
          el("div", { class: "ty-tile-meta", text: a.clientId }),
          el("div", { class: "ty-tile-foot" }, [
            badge("AI Agent"),
            el("button", {
              class: "ty-btn ty-btn-ghost ty-btn-sm",
              type: "button",
              text: "Manage",
              onclick: () => switchTab("agents"),
            }),
          ]),
        ])
      );
    });

    (idps || []).forEach((p) => {
      tiles.push(
        el("article", { class: "ty-tile" }, [
          el("div", { class: "ty-tile-head" }, [
            el("h3", { class: "ty-tile-title", text: p.displayName }),
            badge(p.enabled ? "Enabled" : "Disabled", p.enabled ? "ok" : "warn"),
          ]),
          el("div", { class: "ty-tile-meta", text: `${p.providerPreset} / ${p.alias}` }),
          el("div", { class: "ty-tile-foot" }, [
            badge("Upstream IdP"),
            el("button", {
              class: "ty-btn ty-btn-ghost ty-btn-sm",
              type: "button",
              text: "Configure",
              onclick: () => openIdpDrawer(PRESETS.find((x) => x.id === p.providerPreset) || DEFAULT_GENERIC_PRESET, p),
            }),
          ]),
        ])
      );
    });

    if (!tiles.length) {
      inv.appendChild(
        el("p", {
          class: "ty-muted ty-mb-0",
          text: "No applications or providers registered in this tenant yet. Start by creating an application or connecting a social provider.",
        })
      );
    } else {
      tiles.forEach((tile) => inv.appendChild(tile));
    }
  }

  // ── Applications (OAuth / OIDC + Quickstart Drawer + SAML SP) ───────────

  function classifyClient(c) {
    const meta = c.metadata || {};
    const auth = meta.token_endpoint_auth_method || "client_secret_basic";
    const grants = meta.grant_types || [];
    if (auth === "none") return { key: "spa", label: "SPA / PKCE" };
    if (grants.includes("client_credentials") && !grants.includes("authorization_code")) {
      return { key: "m2m", label: "M2M" };
    }
    return { key: "web", label: "Web / OIDC" };
  }

  function buildQuickstartCode(lang, client) {
    const origin = window.location.origin;
    const meta = client.metadata || {};
    const cid = client.clientId;
    const redirect = (meta.redirect_uris && meta.redirect_uris[0]) || "https://app.example.com/callback";
    const scope = meta.scope || "openid profile email";
    const isPublic = (meta.token_endpoint_auth_method || "") === "none";

    if (lang === "nextjs") {
      return `// auth.ts (Next.js Auth.js / OIDC Provider)
import NextAuth from "next-auth";

export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [{
    id: "hekatekey",
    name: "Hekatekey",
    type: "oidc",
    issuer: "${origin}",
    clientId: "${cid}",${isPublic ? "" : '\n    clientSecret: process.env.HEKATEKEY_CLIENT_SECRET,'}
    authorization: { params: { scope: "${scope}" } },
  }],
});`;
    }
    if (lang === "react") {
      return `// PKCE S256 browser login (oidc-client-ts)
import { UserManager } from "oidc-client-ts";

export const userManager = new UserManager({
  authority: "${origin}",
  client_id: "${cid}",
  redirect_uri: "${redirect}",
  response_type: "code",
  scope: "${scope}",
});

// Trigger login:
// await userManager.signinRedirect();`;
    }
    if (lang === "node") {
      return `// Node.js (openid-client v6)
import * as client from "openid-client";

const config = await client.discovery(
  new URL("${origin}"),
  "${cid}",${isPublic ? "" : "\n  process.env.HEKATEKEY_CLIENT_SECRET,"}
);
const codeVerifier = client.randomPKCECodeVerifier();
const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
const authUrl = client.buildAuthorizationUrl(config, {
  redirect_uri: "${redirect}",
  scope: "${scope}",
  code_challenge: codeChallenge,
  code_challenge_method: "S256",
});`;
    }
    if (lang === "rust") {
      return `// Rust OIDC Discovery + Token Exchange (reqwest)
let discovery: serde_json::Value = reqwest::get("${origin}/.well-known/openid-configuration")
    .await?
    .json()
    .await?;

// Authorize URL: ${origin}/oauth/authorize
// client_id = "${cid}", redirect_uri = "${redirect}", scope = "${scope}"`;
    }
    return `# 1. Inspect OIDC discovery
curl -s ${origin}/.well-known/openid-configuration | jq .

# 2. Exchange authorization code (or client_credentials)
curl -X POST ${origin}/oauth/token \\
  -d "grant_type=client_credentials" \\
  -d "client_id=${cid}" \\
  -d "client_secret=YOUR_CLIENT_SECRET" \\
  -d "scope=${scope}"`;
  }

  function openClientDrawer(client) {
    const orgId = state.me.organization.organizationId;
    const meta = client.metadata || {};
    const kind = classifyClient(client);
    const origin = window.location.origin;

    let activeSub = "quickstart";
    let qsLang = kind.key === "spa" ? "react" : kind.key === "m2m" ? "curl" : "nextjs";

    const subtabBar = el("div", { class: "ty-subtabs" });
    const panelHost = el("div", { class: "ty-form" });

    const subtabs = [
      ["quickstart", "Quickstart"],
      ["settings", "Settings & URIs"],
      ["credentials", "Credentials"],
      ["endpoints", "Endpoints"],
    ];

    function renderSub() {
      subtabBar.textContent = "";
      subtabs.forEach(([id, label]) => {
        subtabBar.appendChild(
          el("button", {
            class: id === activeSub ? "ty-subtab is-active" : "ty-subtab",
            type: "button",
            text: label,
            onclick: () => {
              activeSub = id;
              renderSub();
            },
          })
        );
      });

      panelHost.textContent = "";
      if (activeSub === "quickstart") {
        const langBar = el("div", { class: "ty-chip-bar" }, [
          ["nextjs", "Next.js"],
          ["react", "React SPA"],
          ["node", "Node.js"],
          ["rust", "Rust"],
          ["curl", "cURL"],
        ].map(([id, label]) =>
          el("button", {
            class: id === qsLang ? "ty-chip is-active" : "ty-chip",
            type: "button",
            text: label,
            onclick: () => {
              qsLang = id;
              renderSub();
            },
          })
        ));
        const code = buildQuickstartCode(qsLang, client);
        const codePanel = el("div", { class: "ty-code-panel" }, [
          el("div", { class: "ty-code-bar" }, [
            el("span", { text: `${kind.label} / ${client.clientId}` }),
            el("button", {
              class: "ty-btn ty-btn-secondary ty-btn-sm",
              type: "button",
              text: "Copy Snippet",
              onclick: () => copyText(code, "Snippet copied"),
            }),
          ]),
          el("pre", { class: "ty-pre", text: code }),
        ]);
        panelHost.appendChild(langBar);
        panelHost.appendChild(codePanel);
        return;
      }

      if (activeSub === "settings") {
        const nameInput = el("input", { class: "ty-input", type: "text", value: meta.client_name || "" });
        const redirectsInput = el("input", {
          class: "ty-input ty-input-mono",
          type: "text",
          value: (meta.redirect_uris || []).join(", "),
        });
        const scopesInput = el("input", {
          class: "ty-input ty-input-mono",
          type: "text",
          value: meta.scope || "",
        });
        const form = el(
          "form",
          {
            class: "ty-form",
            onsubmit: async (e) => {
              e.preventDefault();
              const updatedMeta = Object.assign({}, meta, {
                client_name: nameInput.value.trim(),
                scope: scopesInput.value.trim(),
              });
              const uris = redirectsInput.value
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean);
              if (uris.length) updatedMeta.redirect_uris = uris;
              try {
                await api(`/admin/organizations/${orgId}/clients/${encodeURIComponent(client.clientId)}`, {
                  method: "PUT",
                  body: updatedMeta,
                });
                toast("Application settings updated");
                closeDrawer();
                loadClients();
              } catch (err) {
                toast(err.message, true);
              }
            },
          },
          [
            el("div", { class: "ty-field" }, [el("label", { class: "ty-label", text: "Application Name" }), nameInput]),
            el("div", { class: "ty-field" }, [el("label", { class: "ty-label", text: "Redirect URIs (comma-separated)" }), redirectsInput]),
            el("div", { class: "ty-field" }, [el("label", { class: "ty-label", text: "Allowed Scopes" }), scopesInput]),
            el("div", { class: "ty-btn-row" }, [
              el("button", { class: "ty-btn ty-btn-primary ty-btn-sm", type: "submit", text: "Save Changes" }),
            ]),
          ]
        );
        panelHost.appendChild(form);
        return;
      }

      if (activeSub === "credentials") {
        const kv = el("dl", { class: "ty-kv-list" });
        renderKv(kv, [
          ["Client ID", client.clientId],
          ["Auth Method", meta.token_endpoint_auth_method || "client_secret_basic"],
          ["Secret", client.hasSecret ? "Stored (envelope-encrypted)" : "Public client (no secret)"],
          ["Grant Types", (meta.grant_types || []).join(", ") || "-"],
        ]);
        panelHost.appendChild(kv);
        panelHost.appendChild(
          el("div", { class: "ty-btn-row" }, [
            client.hasSecret
              ? el("button", {
                  class: "ty-btn ty-btn-secondary ty-btn-sm",
                  type: "button",
                  text: "Rotate Client Secret",
                  onclick: async () => {
                    try {
                      const r = await api(
                        `/admin/organizations/${orgId}/clients/${encodeURIComponent(client.clientId)}/rotate-secret`,
                        { method: "POST" }
                      );
                      if (r && r.clientSecret) showSecret(`New secret for ${client.clientId}`, r.clientSecret);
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
              text: "Delete Application",
              onclick: async () => {
                if (!confirm(`Delete application ${client.clientId}?`)) return;
                try {
                  await api(`/admin/organizations/${orgId}/clients/${encodeURIComponent(client.clientId)}`, {
                    method: "DELETE",
                  });
                  toast("Application deleted");
                  closeDrawer();
                  loadClients();
                } catch (e) {
                  toast(e.message, true);
                }
              },
            }),
          ])
        );
        return;
      }

      const ep = el("dl", { class: "ty-kv-list" });
      renderKv(ep, [
        ["Issuer", origin],
        ["OIDC Discovery", `${origin}/.well-known/openid-configuration`],
        ["Authorization", `${origin}/oauth/authorize`],
        ["Token", `${origin}/oauth/token`],
        ["UserInfo", `${origin}/oauth/userinfo`],
        ["JWKS", `${origin}/.well-known/jwks.json`],
        ["End Session", `${origin}/oauth/logout`],
      ]);
      panelHost.appendChild(ep);
    }

    renderSub();
    openDrawer(kind.label, meta.client_name || client.clientId, [subtabBar, panelHost]);
  }

  // ── Strict-CSP Contextual Row Menu ──────────────────────────────────────

  let openMenuEl = null;

  function closeOpenMenu() {
    if (openMenuEl) {
      openMenuEl.hidden = true;
      openMenuEl = null;
    }
  }

  document.addEventListener("click", () => closeOpenMenu());
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") closeOpenMenu();
  });

  function contextMenuButton(items, ariaLabel) {
    const valid = items.filter(Boolean);
    if (!valid.length) return el("span", { class: "ty-muted", text: "-" });
    const menu = el("div", { class: "ty-context-menu", role: "menu", hidden: true });
    valid.forEach((item) => {
      if (item.dividerBefore && menu.childElementCount > 0) {
        menu.appendChild(el("div", { class: "ty-context-menu-sep", role: "separator" }));
      }
      menu.appendChild(
        el("button", {
          class: "ty-context-menu-item" + (item.danger ? " is-danger" : ""),
          type: "button",
          role: "menuitem",
          text: item.label,
          onclick: (ev) => {
            ev.stopPropagation();
            closeOpenMenu();
            item.onSelect();
          },
        })
      );
    });
    const trigger = el("button", {
      class: "ty-btn ty-btn-ghost ty-btn-sm ty-kebab-btn",
      type: "button",
      text: "⋯",
      "aria-haspopup": "menu",
      "aria-label": ariaLabel || "Row actions",
      onclick: (ev) => {
        ev.stopPropagation();
        const wasOpen = !menu.hidden;
        closeOpenMenu();
        if (!wasOpen) {
          menu.hidden = false;
          openMenuEl = menu;
          const first = menu.querySelector(".ty-context-menu-item");
          if (first) first.focus();
        }
      },
    });
    return el("div", { class: "ty-menu-anchor" }, [trigger, menu]);
  }

  function renderClientsList() {
    const allClients = state.clients || [];
    const hasAnyClients = allClients.length > 0;
    const filterBar = $("client-type-filters");
    if (filterBar) filterBar.hidden = !hasAnyClients;
    const tableWrap = $("clients-table");
    if (tableWrap) tableWrap.hidden = !hasAnyClients;

    const filter = state.clientFilter;
    const filtered = allClients.filter((c) => filter === "all" || classifyClient(c).key === filter);
    const cards = $("clients-cards");
    cards.textContent = "";
    if (!filtered.length) {
      cards.appendChild(
        el("p", {
          class: "ty-muted ty-mb-0",
          text: hasAnyClients
            ? "No applications match this filter."
            : "No applications registered yet. Click + New Application to register one.",
        })
      );
    } else {
      filtered.forEach((c) => {
        const meta = c.metadata || {};
        const kind = classifyClient(c);
        const isPublic = meta.token_endpoint_auth_method === "none";
        cards.appendChild(
          el("article", { class: "ty-tile" }, [
            el("div", { class: "ty-tile-head" }, [
              el("h3", { class: "ty-tile-title", text: meta.client_name || c.clientId }),
              badge(kind.label, "ok"),
            ]),
            el("div", { class: "ty-tile-meta", text: c.clientId }),
            el("p", {
              class: "ty-tile-desc",
              text: `${meta.token_endpoint_auth_method || "client_secret_basic"} / ${(meta.grant_types || []).join(", ")}`,
            }),
            el("div", { class: "ty-tile-foot" }, [
              el("button", {
                class: "ty-btn ty-btn-primary ty-btn-sm",
                type: "button",
                text: "Quickstart & Details",
                onclick: () => openClientDrawer(c),
              }),
              contextMenuButton(
                [
                  { label: "Copy Client ID", onSelect: () => copyText(c.clientId, "Client ID copied") },
                  !isPublic
                    ? {
                        label: "Rotate Client Secret",
                        onSelect: async () => {
                          if (!confirm(`Rotate secret for ${c.clientId}?`)) return;
                          try {
                            const orgId = state.me.organization.organizationId;
                            const rotated = await api(
                              `/admin/organizations/${orgId}/clients/${encodeURIComponent(c.clientId)}/rotate-secret`,
                              { method: "POST" }
                            );
                            if (rotated && rotated.clientSecret) {
                              showSecret(`Rotated secret for ${c.clientId}`, rotated.clientSecret);
                            }
                            toast("Client secret rotated");
                          } catch (err) {
                            toast(err.message, true);
                          }
                        },
                      }
                    : null,
                ],
                `Actions for ${c.clientId}`
              ),
            ]),
          ])
        );
      });
    }

    if (!hasAnyClients) {
      if (tableWrap) tableWrap.textContent = "";
      return;
    }

    renderTable(
      "clients-table",
      ["Client ID", "Name", "Type", "Auth", "Actions"],
      filtered.map((c) => {
        const meta = c.metadata || {};
        const kind = classifyClient(c);
        const isPublic = meta.token_endpoint_auth_method === "none";
        return [
          el("code", { text: c.clientId }),
          meta.client_name || "-",
          badge(kind.label),
          meta.token_endpoint_auth_method || "client_secret_basic",
          el("div", { class: "ty-btn-row" }, [
            el("button", {
              class: "ty-btn ty-btn-secondary ty-btn-sm",
              type: "button",
              text: "Inspect",
              onclick: () => openClientDrawer(c),
            }),
            contextMenuButton(
              [
                { label: "Quickstart & Details", onSelect: () => openClientDrawer(c) },
                { label: "Copy Client ID", onSelect: () => copyText(c.clientId, "Client ID copied") },
                !isPublic
                  ? {
                      label: "Rotate Client Secret",
                      onSelect: async () => {
                        if (!confirm(`Rotate secret for ${c.clientId}?`)) return;
                        try {
                          const orgId = state.me.organization.organizationId;
                          const rotated = await api(
                            `/admin/organizations/${orgId}/clients/${encodeURIComponent(c.clientId)}/rotate-secret`,
                            { method: "POST" }
                          );
                          if (rotated && rotated.clientSecret) {
                            showSecret(`Rotated secret for ${c.clientId}`, rotated.clientSecret);
                          }
                          toast("Client secret rotated");
                        } catch (err) {
                          toast(err.message, true);
                        }
                      },
                    }
                  : null,
              ],
              `Actions for ${c.clientId}`
            ),
          ]),
        ];
      }),
      ""
    );
  }

  async function loadClients() {
    const orgId = state.me.organization.organizationId;
    const safe = (p) => p.catch(() => null);
    const [clients, samlClients] = await Promise.all([
      safe(api(`/admin/organizations/${orgId}/clients`)),
      safe(api("/organizations/current/saml/clients")),
    ]);
    state.clients = clients || [];
    state.samlClients = samlClients || [];
    renderClientsList();

    renderTable(
      "saml-clients-table",
      ["Entity ID", "ACS URL", "Status", "Actions"],
      state.samlClients.map((sc) => [
        el("code", { text: sc.entityId }),
        el("code", { text: sc.acsUrl }),
        badge(sc.enabled ? "enabled" : "disabled", sc.enabled ? "ok" : "warn"),
        el("button", {
          class: "ty-btn ty-btn-danger ty-btn-sm",
          type: "button",
          text: "Delete",
          onclick: async () => {
            if (!confirm(`Delete SAML Service Provider ${sc.entityId}?`)) return;
            try {
              await api(`/organizations/current/saml/clients/${sc.id}`, { method: "DELETE" });
              toast("SAML Service Provider deleted");
              loadClients();
            } catch (e) {
              toast(e.message, true);
            }
          },
        }),
      ]),
      "No SAML 2.0 Service Providers registered."
    );
  }

  // ── Identity Providers / 20 Presets + SAML 2.0 ──────────────────────────

  function openIdpDrawer(preset, existing) {
    const orgId = state.me.organization.organizationId;
    const origin = window.location.origin;
    const isEdit = Boolean(existing);

    const aliasInput = el("input", {
      class: "ty-input ty-input-mono",
      type: "text",
      value: existing ? existing.alias : preset.id,
      required: true,
      disabled: isEdit,
    });
    const nameInput = el("input", {
      class: "ty-input",
      type: "text",
      value: existing ? existing.displayName : preset.name,
      required: true,
    });
    const clientIdLabel = preset.id === "tiktok" ? "Client Key (TikTok client_key)" : "Client ID";
    const clientIdInput = el("input", {
      class: "ty-input ty-input-mono",
      type: "text",
      value: existing ? existing.clientId : "",
      required: true,
    });
    const secretInput = el("input", {
      class: "ty-input ty-input-mono",
      type: "password",
      placeholder: existing && existing.hasClientSecret ? "Leave blank to keep sealed secret" : "Client Secret",
    });
    const issuerInput = el("input", {
      class: "ty-input ty-input-mono",
      type: "url",
      value: existing ? existing.issuerUrl || "" : "",
      placeholder:
        preset.id === "govbr"
          ? "https://sso.acesso.gov.br/ (or staging)"
          : preset.proto === "OIDC"
            ? "Optional override / OIDC Discovery issuer"
            : "Optional preset override",
    });
    const scopesInput = el("input", {
      class: "ty-input ty-input-mono",
      type: "text",
      value: existing ? (existing.scopes || []).join(" ") : preset.scopes,
    });

    const enabledCheck = el("input", { type: "checkbox", checked: existing ? existing.enabled : true });
    const jitCheck = el("input", { type: "checkbox", checked: existing ? existing.jitProvisioning : true });
    const linkCheck = el("input", { type: "checkbox", checked: existing ? existing.linkByVerifiedEmail : false });
    const discoverCheck = el("input", { type: "checkbox", checked: preset.id === "generic_oidc" });
    const sandboxCheck = el("input", {
      type: "checkbox",
      checked: Boolean(existing && existing.settings && existing.settings.sandbox),
    });

    const callbackCode = el("code", {
      class: "ty-code-block",
      text: `${origin}/auth/broker/${orgId}/${aliasInput.value || preset.id}/callback`,
    });
    aliasInput.addEventListener("input", () => {
      callbackCode.textContent = `${origin}/auth/broker/${orgId}/${aliasInput.value.trim() || preset.id}/callback`;
    });

    const noteBanner = el("div", { class: "ty-alert ty-alert-warn" }, [
      el("strong", { text: `${preset.proto} / Email verification: ${preset.verified}. ` }),
      el("span", { text: preset.note }),
    ]);

    const callbackBlock = el("div", { class: "ty-field" }, [
      el("label", { class: "ty-label", text: "Redirect / Callback URI (register this at the provider)" }),
      el("div", { class: "ty-secret-row" }, [
        callbackCode,
        el("button", {
          class: "ty-btn ty-btn-secondary ty-btn-sm",
          type: "button",
          text: "Copy",
          onclick: () => copyText(callbackCode.textContent, "Callback URI copied"),
        }),
      ]),
    ]);

    const toggleNodes = [
      el("label", { class: "ty-check" }, [enabledCheck, el("span", { text: "Enabled on login page" })]),
      el("label", { class: "ty-check" }, [jitCheck, el("span", { text: "JIT user provisioning" })]),
      el("label", { class: "ty-check" }, [linkCheck, el("span", { text: "Link by verified email" })]),
    ];
    if (preset.proto === "OIDC") {
      toggleNodes.push(el("label", { class: "ty-check" }, [discoverCheck, el("span", { text: "Run OIDC Discovery" })]));
    }
    if (preset.supportsSandbox) {
      toggleNodes.push(
        el("label", { class: "ty-check" }, [
          sandboxCheck,
          el("span", { text: preset.id === "govbr" ? "Staging / Homologacao (sandbox)" : "Sandbox environment" }),
        ])
      );
    }

    const form = el(
      "form",
      {
        class: "ty-form",
        onsubmit: async (e) => {
          e.preventDefault();
          const settings = Object.assign({}, (existing && existing.settings) || {});
          if (preset.supportsSandbox) settings.sandbox = sandboxCheck.checked;
          const payload = {
            displayName: nameInput.value.trim(),
            providerPreset: preset.id,
            clientId: clientIdInput.value.trim(),
            enabled: enabledCheck.checked,
            jitProvisioning: jitCheck.checked,
            linkByVerifiedEmail: linkCheck.checked,
            discover: preset.proto === "OIDC" && discoverCheck.checked,
            settings,
          };
          if (!isEdit) payload.alias = aliasInput.value.trim().toLowerCase();
          if (secretInput.value.trim()) payload.clientSecret = secretInput.value.trim();
          if (issuerInput.value.trim()) payload.issuerUrl = issuerInput.value.trim();
          const rawScopes = scopesInput.value.trim();
          if (rawScopes) payload.scopes = rawScopes.split(/[\s,]+/).filter(Boolean);

          try {
            if (isEdit) {
              await api(`/organizations/current/identity-providers/${encodeURIComponent(existing.alias)}`, {
                method: "PUT",
                body: payload,
              });
              toast(`Updated ${existing.alias}`);
            } else {
              await api("/organizations/current/identity-providers", {
                method: "POST",
                body: payload,
              });
              toast(`Configured ${preset.name}`);
            }
            closeDrawer();
            loadConnections();
          } catch (err) {
            toast(err.message, true);
          }
        },
      },
      [
        noteBanner,
        callbackBlock,
        el("div", { class: "ty-form-grid" }, [
          el("div", { class: "ty-field" }, [el("label", { class: "ty-label", text: "Alias" }), aliasInput]),
          el("div", { class: "ty-field" }, [el("label", { class: "ty-label", text: "Display Name" }), nameInput]),
          el("div", { class: "ty-field" }, [el("label", { class: "ty-label", text: clientIdLabel }), clientIdInput]),
          el("div", { class: "ty-field" }, [el("label", { class: "ty-label", text: "Client Secret" }), secretInput]),
        ]),
        el("div", { class: "ty-field" }, [el("label", { class: "ty-label", text: "Issuer URL (optional)" }), issuerInput]),
        el("div", { class: "ty-field" }, [el("label", { class: "ty-label", text: "Scopes" }), scopesInput]),
        el("div", { class: "ty-toggle-grid" }, toggleNodes),
        el("div", { class: "ty-btn-row" }, [
          el("button", {
            class: "ty-btn ty-btn-primary",
            type: "submit",
            text: isEdit ? "Save Provider" : `Enable ${preset.name}`,
          }),
          isEdit
            ? el("button", {
                class: "ty-btn ty-btn-danger",
                type: "button",
                text: "Delete Provider",
                onclick: async () => {
                  if (!confirm(`Delete identity provider ${existing.alias}?`)) return;
                  try {
                    await api(`/organizations/current/identity-providers/${encodeURIComponent(existing.alias)}`, {
                      method: "DELETE",
                    });
                    toast("Identity provider deleted");
                    closeDrawer();
                    loadConnections();
                  } catch (err) {
                    toast(err.message, true);
                  }
                },
              })
            : null,
        ]),
      ]
    );

    openDrawer(isEdit ? "Edit Identity Provider" : "Configure Preset", preset.name, [form]);
  }

  function renderPresetGallery() {
    const q = ($("preset-search").value || "").trim().toLowerCase();
    const cat = state.presetCategory;
    const configuredPresets = new Set((state.idps || []).map((p) => p.providerPreset));

    const filtered = PRESETS.filter((p) => {
      const catOk = cat === "all" || p.cat === cat;
      const qOk = !q || `${p.id} ${p.name} ${p.proto} ${p.note}`.toLowerCase().includes(q);
      return catOk && qOk;
    });

    const box = $("presets-gallery");
    box.textContent = "";
    if (!filtered.length) {
      box.appendChild(el("p", { class: "ty-muted ty-mb-0", text: "No presets match your search." }));
      return;
    }
    filtered.forEach((p) => {
      const isConfigured = configuredPresets.has(p.id);
      box.appendChild(
        el(
          "button",
          {
            class: "ty-preset-card",
            type: "button",
            onclick: () => openIdpDrawer(p, null),
          },
          [
            el("div", { class: "ty-preset-head" }, [
              el("span", { class: "ty-preset-name", text: p.name }),
              isConfigured ? badge("Configured", "ok") : badge(p.proto),
            ]),
            el("span", { class: "ty-preset-note", text: p.note }),
          ]
        )
      );
    });
  }

  async function loadConnections() {
    const orgId = state.me.organization.organizationId;
    const origin = window.location.origin;
    const safe = (p) => p.catch(() => null);
    const [idps, samlIdps] = await Promise.all([
      safe(api("/organizations/current/identity-providers")),
      safe(api("/organizations/current/saml/providers")),
    ]);
    state.idps = idps || [];
    state.samlIdps = samlIdps || [];

    renderTable(
      "idps-table",
      ["Alias", "Preset", "Status", "Linking", "Callback URL", "Actions"],
      state.idps.map((p) => {
        const cb = `${origin}/auth/broker/${orgId}/${p.alias}/callback`;
        const preset = PRESETS.find((x) => x.id === p.providerPreset) || DEFAULT_GENERIC_PRESET;
        return [
          el("strong", { text: `${p.displayName} (${p.alias})` }),
          badge(p.providerPreset),
          badge(p.enabled ? "enabled" : "disabled", p.enabled ? "ok" : "warn"),
          p.linkByVerifiedEmail ? badge("verified-email", "ok") : badge("manual"),
          el("button", {
            class: "ty-btn ty-btn-ghost ty-btn-sm",
            type: "button",
            text: "Copy Callback",
            onclick: () => copyText(cb, "Callback URL copied"),
          }),
          el("div", { class: "ty-btn-row" }, [
            el("button", {
              class: "ty-btn ty-btn-secondary ty-btn-sm",
              type: "button",
              text: "Edit",
              onclick: () => openIdpDrawer(preset, p),
            }),
          ]),
        ];
      }),
      "No OIDC or social providers configured yet. Pick a preset from the gallery below."
    );

    renderPresetGallery();

    renderTable(
      "saml-idps-table",
      ["Alias", "Display Name", "Entity ID", "Status", "Actions"],
      state.samlIdps.map((sp) => [
        el("code", { text: sp.alias }),
        sp.displayName,
        el("code", { text: sp.entityId }),
        badge(sp.enabled ? "enabled" : "disabled", sp.enabled ? "ok" : "warn"),
        el("button", {
          class: "ty-btn ty-btn-danger ty-btn-sm",
          type: "button",
          text: "Delete",
          onclick: async () => {
            if (!confirm(`Delete SAML IdP ${sp.alias}?`)) return;
            try {
              await api(`/organizations/current/saml/providers/${sp.id}`, { method: "DELETE" });
              toast("SAML IdP deleted");
              loadConnections();
            } catch (e) {
              toast(e.message, true);
            }
          },
        }),
      ]),
      "No SAML 2.0 Identity Providers configured."
    );
  }

  // ── Security & MFA Policies ─────────────────────────────────────────────

  async function loadSecurity() {
    const orgId = state.me.organization.organizationId;
    const safe = (p) => p.catch(() => null);
    const [orgData, globalData, streams] = await Promise.all([
      safe(api(`/admin/organizations/${orgId}/settings`)),
      safe(api("/admin/settings")),
      safe(api(`/admin/organizations/${orgId}/ssf/streams`)),
    ]);

    state.orgOverrides = orgData;
    state.globalSettings = globalData;

    if (orgData) {
      const ov = orgData.overrides || {};
      const pw = ov.passwordPolicy || {};
      $("org-policy-version").textContent = `v${orgData.version}`;
      $("org-custom-domain").value = ov.customDomain || "";
      $("org-fapi").value = ov.fapiProfile || "";
      $("org-access-ttl").value = ov.accessTokenTtlSeconds || "";
      $("org-pw-min").value = pw.minLength || "";
      $("org-mfa-ttl").value = ov.mfaChallengeTtlSeconds || "";
      $("org-reg-allowed").checked = ov.registrationAllowed === true;
      $("org-verify-email").checked = ov.verifyEmail === true;
      $("org-reset-pw").checked = ov.resetPasswordAllowed !== false;
      $("org-login-email").checked = ov.loginWithEmailAllowed !== false;
      $("org-token-exchange").checked = ov.tokenExchangeEnabled === true;
      $("org-hibp").checked = pw.hibpCheckEnabled === true;
      $("org-policy-form").querySelectorAll("input,select,button").forEach((n) => { n.disabled = false; });
    } else {
      $("org-policy-version").textContent = "Operator only";
      $("org-policy-form").querySelectorAll("input,select,button").forEach((n) => { n.disabled = true; });
    }

    if (globalData && globalData.settings) {
      const s = globalData.settings;
      $("global-sec-version").textContent = `v${globalData.version}`;
      $("sec-totp-issuer").value = (s.mfa && s.mfa.totpIssuer) || "";
      $("sec-webauthn-name").value = (s.webauthn && s.webauthn.rpName) || "";
      $("sec-webauthn-rpid").value = (s.webauthn && s.webauthn.rpId) || "";
      $("sec-pw-min").value = (s.passwordPolicy && s.passwordPolicy.minLength) || "";
      $("sec-webauthn-uv").checked = Boolean(s.webauthn && s.webauthn.requireUserVerification);
      $("sec-dpop-nonce").checked = Boolean(s.dpop && s.dpop.requireNonce);
      $("sec-hibp").checked = Boolean(s.passwordPolicy && s.passwordPolicy.hibpCheckEnabled);
      $("sec-secure-cookies").checked = Boolean(s.secureCookies);
      $("global-sec-form").querySelectorAll("input,button").forEach((n) => { n.disabled = false; });
    } else {
      $("global-sec-version").textContent = "Operator only";
      $("global-sec-form").querySelectorAll("input,button").forEach((n) => { n.disabled = true; });
    }

    renderTable(
      "ssf-streams-table",
      ["Stream ID", "Status", "Delivery", "Events"],
      (streams || []).map((st) => [
        el("code", { text: st.stream_id || st.streamId || "-" }),
        badge(st.status || "enabled", (st.status || "enabled") === "enabled" ? "ok" : "warn"),
        (st.delivery && st.delivery.method) || "-",
        (st.events_delivered || st.eventsDelivered || []).length + " types",
      ]),
      "No Shared Signals (SSF / CAEP) streams registered for this organization."
    );
  }

  // ── Members & Sessions ──────────────────────────────────────────────────

  function renderMembersTable() {
    const allMembers = state.members || [];
    const filterEl = $("members-filter");
    const q = (filterEl.value || "").trim().toLowerCase();
    if (filterEl) filterEl.hidden = allMembers.length === 0 && !q;
    const list = allMembers.filter((m) => {
      if (!q) return true;
      return `${m.email || ""} ${m.userName || ""} ${m.role || ""} ${m.userId || ""}`.toLowerCase().includes(q);
    });
    renderTable(
      "members-table",
      ["Member", "Role", "Status", "Joined", "Actions"],
      list.map((m) => {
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
        return [
          name,
          roleSelect,
          badge(m.status, m.status === "active" ? "ok" : "warn"),
          fmtDate(m.joinedAt),
          el("button", {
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
          }),
        ];
      }),
      "No matching members."
    );
  }

  async function loadMembers() {
    const orgId = state.me.organization.organizationId;
    const safe = (p) => p.catch(() => []);
    const [members, invites, sessions] = await Promise.all([
      safe(api("/organizations/current/members")),
      safe(api("/organizations/current/invitations")),
      safe(api(`/admin/organizations/${orgId}/sessions`)),
    ]);

    state.members = members || [];
    renderMembersTable();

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
        s.ipAddress || "-",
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

  // ── API Keys, Agents, Resources, UI Studio, SCIM & Audit, Settings ───────

  async function loadApiKeys() {
    try {
      const keys = await api("/organizations/current/api-keys");
      renderTable(
        "apikeys-table",
        ["Name", "Scopes", "Status", "Created", "Actions"],
        (keys || []).map((k) => [
          k.name,
          (k.scopes || []).join(", ") || "-",
          k.revokedAt ? badge("revoked", "danger") : badge("active", "ok"),
          fmtDate(k.createdAt),
          k.revokedAt
            ? "-"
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
          (a.scopes || []).join(", ") || "-",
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
            : "-",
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
        (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[ch])
      );
      $("preview-frame").srcdoc = `<html><body><p>${escaped}</p></body></html>`;
    }
  }

  async function loadScimAndAudit() {
    const orgId = state.me.organization.organizationId;
    const safe = (p) => p.catch(() => null);
    const [tokens, audit] = await Promise.all([
      safe(api(`/admin/organizations/${orgId}/scim-tokens`)),
      safe(api("/organizations/current/audit-events?limit=80")),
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
          ? "-"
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
    const allEvents = state.auditEvents || [];
    const filterEl = $("audit-filter");
    const exportBtn = $("audit-export-btn");
    const q = (filterEl.value || "").trim().toLowerCase();
    if (filterEl) filterEl.hidden = allEvents.length === 0 && !q;
    if (exportBtn) exportBtn.hidden = allEvents.length === 0;
    const filtered = q
      ? allEvents.filter((ev) =>
          `${ev.eventType || ""} ${ev.ip || ""} ${JSON.stringify(ev.metadata || {})}`.toLowerCase().includes(q)
        )
      : allEvents;
    renderTable(
      "audit-table",
      ["Time", "Event", "IP", "Metadata", "Inspect"],
      filtered.map((ev) => [
        fmtDate(ev.createdAt),
        el("code", { text: ev.eventType }),
        ev.ip || "-",
        el("code", { text: JSON.stringify(ev.metadata || {}).slice(0, 72) }),
        el("button", {
          class: "ty-btn ty-btn-ghost ty-btn-sm",
          type: "button",
          text: "JSON",
          onclick: () =>
            openDrawer("Audit Event", ev.eventType || "Event", [
              el("pre", { class: "ty-pre", text: JSON.stringify(ev, null, 2) }),
            ]),
        }),
      ]),
      "No audit events."
    );
  }

  async function loadSettings() {
    const orgId = state.me.organization.organizationId;
    const safe = (p) => p.catch(() => null);
    const [data, seal, orgSettings] = await Promise.all([
      safe(api("/admin/settings")),
      safe(api("/admin/seal")),
      safe(api(`/admin/organizations/${orgId}/settings`)),
    ]);

    const posture = $("deployment-posture-grid");
    posture.textContent = "";
    const cards = [
      {
        title: "Multi-Tenant Isolation",
        status: "Active",
        tone: "ok",
        desc: `${(state.me.organizations || []).length} tenant(s) isolated with AAD-bound envelope secrets and per-org overrides.`,
      },
      {
        title: "Root Key Sealing & PQC",
        status: seal ? (seal.sealed ? "Sealed" : "Unsealed") : "Operator View",
        tone: seal && !seal.sealed ? "ok" : "warn",
        desc: "Supports ML-DSA-65/87 post-quantum signing keys and zero-downtime key rotation.",
      },
      {
        title: "Custom Domain Routing",
        status: orgSettings && orgSettings.overrides && orgSettings.overrides.customDomain ? "Configured" : "Default",
        tone: orgSettings && orgSettings.overrides && orgSettings.overrides.customDomain ? "ok" : "",
        desc: "Configure per-tenant customDomain in Security & MFA to serve hosted pages on a dedicated host.",
      },
      {
        title: "Embedded Strict-CSP Console",
        status: "Verified",
        tone: "ok",
        desc: "Zero external runtime assets, same-origin cookie session auth, and runtime settings validated on write.",
      },
    ];
    cards.forEach((c) => {
      posture.appendChild(
        el("article", { class: "ty-tile" }, [
          el("div", { class: "ty-tile-head" }, [
            el("h3", { class: "ty-tile-title", text: c.title }),
            badge(c.status, c.tone),
          ]),
          el("p", { class: "ty-tile-desc", text: c.desc }),
        ])
      );
    });

    if (data) {
      state.globalSettings = data;
      $("settings-version").textContent = `v${data.version}`;
      $("settings-json").value = JSON.stringify(data.settings, null, 2);
      $("settings-json").disabled = false;
    } else {
      $("settings-version").textContent = "Restricted";
      $("settings-json").value = "Platform operator permissions required to view or edit global settings.";
      $("settings-json").disabled = true;
    }
  }

  // ── Event Wiring ────────────────────────────────────────────────────────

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

  $("org-select").addEventListener("change", () => switchOrganization($("org-select").value));
  $("new-org-btn").addEventListener("click", () => $("org-dialog").showModal());
  $("tenant-new-btn").addEventListener("click", () => $("org-dialog").showModal());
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
      toast("Tenant organization created");
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.querySelectorAll(".ty-nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  $("overview-manage-tenants").addEventListener("click", () => switchTab("tenants"));
  $("tenant-goto-apps").addEventListener("click", () => switchTab("clients"));
  $("tenant-goto-idps").addEventListener("click", () => switchTab("connections"));
  $("refresh-btn").addEventListener("click", loadActiveTab);
  $("lang-toggle").addEventListener("click", toggleLang);
  $("auth-lang-toggle").addEventListener("click", toggleLang);
  $("theme-toggle").addEventListener("click", cycleTheme);
  $("auth-theme-toggle").addEventListener("click", cycleTheme);
  $("secret-banner-close").addEventListener("click", () => { $("secret-banner").hidden = true; });
  $("secret-banner-copy").addEventListener("click", () => copyText($("secret-banner-value").textContent || ""));

  // Drawer & Command Palette
  $("drawer-close-btn").addEventListener("click", closeDrawer);
  $("drawer-backdrop").addEventListener("click", closeDrawer);
  $("cmd-open-btn").addEventListener("click", openCmdPalette);
  $("topbar-cmd-btn").addEventListener("click", openCmdPalette);
  $("cmd-input").addEventListener("input", () => renderCmdResults($("cmd-input").value));
  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k" && state.me) {
      e.preventDefault();
      openCmdPalette();
    } else if (e.key === "Escape" && !$("inspector-drawer").hidden) {
      closeDrawer();
    }
  });

  // Overview actions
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
      toast("New signing keys published");
      loadOverview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Tenant profile & slug
  $("tenant-profile-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const name = $("tenant-name-input").value.trim();
      if (name && name !== state.me.organization.name) {
        await api("/organizations/current", { method: "PATCH", body: { name } });
      }
      const slugVal = $("tenant-slug-input").value.trim();
      if (slugVal) {
        await api("/organizations/current/slug", { method: "PUT", body: { slug: slugVal } });
      }
      const me = await api("/auth/me");
      enterApp(me);
      toast("Tenant identity updated");
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Applications
  $("client-type-filters").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-filter]");
    if (!btn) return;
    state.clientFilter = btn.dataset.filter;
    $("client-type-filters").querySelectorAll(".ty-chip").forEach((c) => {
      c.classList.toggle("is-active", c === btn);
    });
    renderClientsList();
  });

  $("toggle-new-client-btn").addEventListener("click", () => {
    $("new-client-panel").hidden = !$("new-client-panel").hidden;
  });
  $("close-new-client-btn").addEventListener("click", () => {
    $("new-client-panel").hidden = true;
  });

  $("client-template").addEventListener("change", () => {
    const tpl = $("client-template").value;
    if (tpl === "spa") {
      $("client-auth").value = "none";
      $("client-scopes").value = "openid profile email";
    } else if (tpl === "m2m") {
      $("client-auth").value = "client_secret_basic";
      $("client-redirects").value = "";
      $("client-scopes").value = "read write";
    } else {
      $("client-auth").value = "client_secret_basic";
      $("client-scopes").value = "openid profile email offline_access";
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
    const grantTypes = redirects.length ? ["authorization_code", "refresh_token"] : ["client_credentials"];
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
      $("new-client-panel").hidden = true;
      if (created && created.clientSecret) {
        showSecret(`Client secret for ${created.clientId}`, created.clientSecret);
      }
      toast(`Application ${created.clientId} created`);
      loadClients();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("copy-saml-idp-meta-btn").addEventListener("click", () => {
    const orgId = state.me.organization.organizationId;
    copyText(`${window.location.origin}/saml/${orgId}/idp/metadata`, "SAML IdP metadata URL copied");
  });

  $("saml-client-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/organizations/current/saml/clients", {
        method: "POST",
        body: {
          entityId: $("saml-sp-entity").value.trim(),
          acsUrl: $("saml-sp-acs").value.trim(),
          enabled: true,
        },
      });
      $("saml-sp-entity").value = "";
      $("saml-sp-acs").value = "";
      toast("SAML Service Provider registered");
      loadClients();
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Identity Providers
  $("new-custom-idp-btn").addEventListener("click", () => openIdpDrawer(DEFAULT_GENERIC_PRESET, null));
  $("preset-search").addEventListener("input", renderPresetGallery);
  $("preset-cat-filters").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-cat]");
    if (!btn) return;
    state.presetCategory = btn.dataset.cat;
    $("preset-cat-filters").querySelectorAll(".ty-chip").forEach((c) => {
      c.classList.toggle("is-active", c === btn);
    });
    renderPresetGallery();
  });

  $("copy-saml-sp-meta-btn").addEventListener("click", () => {
    const orgId = state.me.organization.organizationId;
    copyText(`${window.location.origin}/saml/${orgId}/metadata`, "SAML SP metadata URL copied");
  });

  $("saml-idp-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/organizations/current/saml/providers", {
        method: "POST",
        body: {
          alias: $("saml-idp-alias").value.trim().toLowerCase(),
          displayName: $("saml-idp-name").value.trim(),
          metadataUrl: $("saml-idp-metadata-url").value.trim(),
          enabled: true,
          jitProvisioning: true,
        },
      });
      $("saml-idp-alias").value = "";
      $("saml-idp-name").value = "";
      $("saml-idp-metadata-url").value = "";
      toast("SAML 2.0 Identity Provider added");
      loadConnections();
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Security & MFA policies
  $("org-policy-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgId = state.me.organization.organizationId;
    const base = Object.assign({}, (state.orgOverrides && state.orgOverrides.overrides) || {});
    base.customDomain = $("org-custom-domain").value.trim() || null;
    base.fapiProfile = $("org-fapi").value || null;
    base.accessTokenTtlSeconds = $("org-access-ttl").value ? Number($("org-access-ttl").value) : null;
    base.mfaChallengeTtlSeconds = $("org-mfa-ttl").value ? Number($("org-mfa-ttl").value) : null;
    base.registrationAllowed = $("org-reg-allowed").checked;
    base.verifyEmail = $("org-verify-email").checked;
    base.resetPasswordAllowed = $("org-reset-pw").checked;
    base.loginWithEmailAllowed = $("org-login-email").checked;
    base.tokenExchangeEnabled = $("org-token-exchange").checked;
    const pw = Object.assign({}, base.passwordPolicy || {});
    if ($("org-pw-min").value) pw.minLength = Number($("org-pw-min").value);
    pw.hibpCheckEnabled = $("org-hibp").checked;
    base.passwordPolicy = pw;
    try {
      const saved = await api(`/admin/organizations/${orgId}/settings`, { method: "PUT", body: base });
      state.orgOverrides = saved;
      $("org-policy-version").textContent = `v${saved.version}`;
      toast("Tenant authentication policy saved");
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("org-policy-reset-btn").addEventListener("click", async () => {
    if (!confirm("Remove all per-tenant overrides and inherit global defaults?")) return;
    const orgId = state.me.organization.organizationId;
    try {
      await api(`/admin/organizations/${orgId}/settings`, { method: "DELETE" });
      toast("Tenant overrides cleared");
      loadSecurity();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("global-sec-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.globalSettings || !state.globalSettings.settings) return;
    const next = JSON.parse(JSON.stringify(state.globalSettings.settings));
    next.mfa = Object.assign({}, next.mfa || {}, { totpIssuer: $("sec-totp-issuer").value.trim() || "Hekatekey" });
    next.webauthn = Object.assign({}, next.webauthn || {}, {
      rpName: $("sec-webauthn-name").value.trim() || "Hekatekey",
      rpId: $("sec-webauthn-rpid").value.trim() || null,
      requireUserVerification: $("sec-webauthn-uv").checked,
    });
    next.dpop = Object.assign({}, next.dpop || {}, { requireNonce: $("sec-dpop-nonce").checked });
    next.passwordPolicy = Object.assign({}, next.passwordPolicy || {}, {
      hibpCheckEnabled: $("sec-hibp").checked,
    });
    if ($("sec-pw-min").value) next.passwordPolicy.minLength = Number($("sec-pw-min").value);
    next.secureCookies = $("sec-secure-cookies").checked;
    try {
      const saved = await api("/admin/settings", { method: "PUT", body: next });
      state.globalSettings = saved;
      $("global-sec-version").textContent = `v${saved.version}`;
      toast("Global security settings saved");
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("rotate-ssf-key-btn").addEventListener("click", async () => {
    try {
      await api("/admin/ssf/signing-keys/rotate", { method: "POST", body: {} });
      toast("SSF signing key rotated");
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Members, API keys, Resources, UI Studio, SCIM, Audit, Settings
  $("members-filter").addEventListener("input", renderMembersTable);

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

  $("audit-export-btn").addEventListener("click", () => {
    const blob = new Blob([JSON.stringify(state.auditEvents || [], null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = el("a", { href: url, download: `hekatekey-audit-${state.me.organization.organizationId}.json` });
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  $("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const parsed = JSON.parse($("settings-json").value);
      const updated = await api("/admin/settings", { method: "PUT", body: parsed });
      state.globalSettings = updated;
      $("settings-version").textContent = `v${updated.version}`;
      toast("Deployment settings saved");
    } catch (err) {
      toast(err.message, true);
    }
  });

  boot();
})();
