(() => {
  "use strict";

  const ALLOWED_SECTIONS = new Set([
    "overview",
    "realms",
    "users",
    "groups-roles",
    "clients",
    "client-scopes",
    "identity-providers",
    "security-audit",
    "agents",
    "integrations",
    "ui-studio",
  ]);

  const LEGACY_SECTION_MAP = Object.assign(Object.create(null), {
    instances: "overview",
    members: "users",
    access: "groups-roles",
    groups: "groups-roles",
    roles: "groups-roles",
    apikeys: "integrations",
    resources: "clients",
    federation: "identity-providers",
    security: "security-audit",
    theme: "ui-studio",
    scim: "integrations",
    settings: "realms",
  });

  const SUB_SECTION_MAP = Object.assign(Object.create(null), {
    oidcSaml: "clients",
    "oidc-saml": "clients",
    clients: "clients",
    clientScopes: "client-scopes",
    "client-scopes": "client-scopes",
    federation: "identity-providers",
    "identity-providers": "identity-providers",
    auditKeys: "security-audit",
    "audit-keys": "security-audit",
    "security-audit": "security-audit",
    aiAgents: "agents",
    "ai-agents": "agents",
    agents: "agents",
    integrations: "integrations",
    "ui-studio": "ui-studio",
    uiStudio: "ui-studio",
    groups: "groups-roles",
    realmRoles: "groups-roles",
    clientRoles: "clients",
  });

  const MODULE_FOR_TAB = Object.assign(Object.create(null), {
    overview: "overview",
    realms: "realms",
    users: "users",
    "groups-roles": "access",
    clients: "clients",
    "client-scopes": "clients",
    "identity-providers": "clients",
    "security-audit": "security",
    agents: "security",
    integrations: "security",
    "ui-studio": "security",
  });

  const COLOR_FIELDS = [
    "primary",
    "onPrimary",
    "accent",
    "background",
    "surface",
    "text",
    "muted",
    "border",
    "danger",
  ];

  const I18N = {
    en: {
      "auth.title": "Sign in to Console",
      "auth.subtitle": "Post-quantum open-source identity & authentication server in Rust.",
      "auth.identifier": "Email or username",
      "auth.password": "Password",
      "auth.submit": "Sign in",
      "auth.forgot": "Forgot your password?",
      "auth.or": "or",
      "auth.passkey": "Sign in with passkey",
      "auth.passkey_unsupported": "This browser does not support passkeys (WebAuthn).",
      "auth.session_expired": "Your session expired. Sign in again to continue.",
      "auth.reauth_required": "Fresh sign-in required to continue this sensitive action.",
      "auth.mfa_help": "Enter the 6-digit authenticator code or a backup code.",
      "auth.mfa_code": "Verification code",
      "auth.verify": "Verify",
      "auth.signout": "Sign out",
      "sidebar.org": "Organization",
      "group.environment": "Environment",
      "group.directory": "Directory",
      "group.platform": "Platform",
      "nav.overview": "Overview",
      "nav.realms": "Realms",
      "nav.users": "Users",
      "nav.access": "Access",
      "nav.groups_roles": "Groups & Roles",
      "nav.clients": "Clients",
      "nav.client_scopes": "Client Scopes",
      "nav.identity_providers": "Federation & IdPs",
      "nav.security": "Security",
      "nav.my_account": "Account",
      "topbar.signed_in": "Signed In",
      "subnav.caption": "Workspace views",
      "sub.oidc_saml": "OIDC & SAML",
      "sub.oidc_saml_desc": "Apps, metadata & policies",
      "sub.client_scopes": "Client Scopes",
      "sub.client_scopes_desc": "Default & optional scopes",
      "sub.federation": "Federation & IdPs",
      "sub.federation_desc": "OIDC, Social & SAML 2.0",
      "sub.audit_keys": "Audit & Keys",
      "sub.audit_keys_desc": "Sessions, events & JWKS",
      "sub.ai_agents": "AI Agents",
      "sub.ai_agents_desc": "Kill switch & grants",
      "sub.integrations": "API Keys, SCIM & SSF",
      "sub.integrations_desc": "Tokens & event streams",
      "sub.ui_studio": "Hosted UI Studio",
      "sub.ui_studio_desc": "Themes, CSS & templates",
      "groups.heading": "Groups Hierarchy",
      "groups.create": "Create Group",
      "roles.heading": "Realm Roles",
      "roles.create": "Create Role",
      "scopes.create": "Create Client Scope",
      "scopes.submit": "Create Scope",
      "scopes.list": "Realm Client Scopes",
      "idp.oidc_heading": "OIDC & Social Identity Providers",
      "idp.create_oidc": "Add Identity Provider",
      "idp.saml_idp_heading": "SAML 2.0 Upstream Identity Providers",
      "idp.create_saml_idp": "Add SAML 2.0 Identity Provider",
      "idp.saml_sp_heading": "SAML 2.0 Downstream Service Providers (SP Clients)",
      "idp.create_saml_sp": "Register SAML SP Client",
      "nav.security_audit": "Audit & Keys",
      "nav.agents": "AI Agents",
      "nav.integrations": "API Keys, SCIM & SSF",
      "nav.ui_studio": "Hosted UI Studio",
      "common.refresh": "Refresh",
      "common.dismiss": "Dismiss",
      "common.copy": "Copy",
      "common.cancel": "Cancel",
      "common.create": "Create",
      "common.search": "Search",
      "common.close": "Close",
      "theme.auto": "Auto",
      "theme.dark": "Dark",
      "theme.light": "Light",
      "theme.label_prefix": "Theme",
      "users.directory": "Realm Users Directory",
      "users.create": "Create User",
      "users.create_submit": "Create User",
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
      "realms.org_heading": "Organization Overrides & Realm Slug",
      "realms.save_slug": "Set Realm Slug",
      "realms.org_help": "Per-organization overrides (customDomain, fapiProfile, registrationPolicy, TTLs, signingAlgorithm). Platform operators only.",
      "realms.save_org": "Save Organization Overrides",
      "realms.reset_org": "Reset Overrides",
      "settings.heading": "Deployment Settings (Platform Operators)",
      "settings.help": "Every runtime setting is stored in your configured backend and validated on write.",
      "settings.save": "Save Settings",
      "members.invite": "Invite Member",
      "members.send_invite": "Create Invitation",
      "members.heading": "Organization Members",
      "members.invitations": "Open Invitations",
      "members.sessions": "Active Sessions",
      "clients.create": "Register OAuth / OIDC Client",
      "clients.desktop_preset": "Desktop App Preset (PKCE)",
      "clients.name": "Client Name",
      "clients.auth": "Auth Method",
      "clients.app_type": "Application Type",
      "clients.redirects": "Redirect URIs (comma-separated)",
      "clients.scopes": "Scopes (space-separated)",
      "clients.submit": "Create Client",
      "clients.list": "Registered Clients",
      "resources.create": "Register Protected Resource (RFC 8707)",
      "resources.submit": "Register",
      "audit.heading": "Security Audit Log",
      "audit.keys_heading": "Signing Keys (JWKS)",
      "audit.logout_all": "Sign Out All",
      "agents.list": "Registered AI Agents",
      "agents.help": "Agents are first-class principals with a human sponsor, scope/resource ceilings, DPoP-bound tokens, and an instant kill switch.",
      "apikeys.create": "Create Organization API Key",
      "apikeys.submit": "Mint API Key",
      "scim.create": "Mint SCIM 2.0 Provisioning Token",
      "scim.submit": "Mint SCIM Token",
      "ssf.heading": "Shared Signals Framework (SSF 1.0)",
      "ssf.rotate_key": "Rotate SET Key",
      "theme.studio": "Hosted UI Studio",
      "theme.scope_org": "Current Organization",
      "theme.scope_global": "Global Default (Operators)",
      "theme.display_name": "Display Name",
      "theme.layout": "Layout",
      "theme.font": "Font Stack",
      "theme.radius": "Radius (0–32px)",
      "theme.social_proof": "Tagline / Social Proof",
      "theme.light_colors": "Light Palette Colors (#hex)",
      "theme.dark_colors": "Dark Palette Colors (#hex)",
      "theme.asset_bindings": "Brand Assets (Logo, Favicon, Background, Font)",
      "theme.footer_links": "Footer Links (up to 6 https URLs)",
      "theme.add_link": "Add Link",
      "theme.save": "Save Theme",
      "theme.refresh_preview": "Refresh Preview",
      "theme.preview": "Live Hosted Page Preview",
      "studio.tab_theme": "Theme",
      "studio.tab_assets": "Assets",
      "studio.tab_css": "Custom CSS",
      "studio.tab_templates": "Templates",
      "studio.tab_i18n": "Texts (i18n)",
      "studio.asset_kind": "Asset Kind",
      "studio.asset_file": "File (PNG, JPEG, SVG, WebP, ICO, WOFF2)",
      "studio.upload_asset": "Upload Asset",
      "studio.css_editor": "Custom Stylesheet (validated server-side, max 64 KiB)",
      "studio.save_css": "Save CSS",
      "studio.reset_css": "Reset CSS",
      "studio.load_template": "Load",
      "studio.save_template": "Save Template",
      "studio.reset_template": "Reset Template",
      "studio.locale": "Locale",
      "studio.save_text": "Save Text",
      "org.create_title": "Create Organization",
      "org.name": "Organization Name",
    },
    "pt-BR": {
      "auth.title": "Entrar no Console",
      "auth.subtitle": "Servidor open-source de identidade e autenticação pós-quântica em Rust.",
      "auth.identifier": "E-mail ou usuário",
      "auth.password": "Senha",
      "auth.submit": "Entrar",
      "auth.forgot": "Esqueceu sua senha?",
      "auth.or": "ou",
      "auth.passkey": "Entrar com chave de acesso",
      "auth.passkey_unsupported": "Este navegador não oferece suporte a chaves de acesso (WebAuthn).",
      "auth.session_expired": "Sua sessão expirou. Entre novamente para continuar.",
      "auth.reauth_required": "É necessário entrar novamente para concluir esta ação sensível.",
      "auth.mfa_help": "Informe o código de 6 dígitos do autenticador ou um código de recuperação.",
      "auth.mfa_code": "Código de verificação",
      "auth.verify": "Verificar",
      "auth.signout": "Sair",
      "sidebar.org": "Organização",
      "group.environment": "Ambiente",
      "group.directory": "Diretório",
      "group.platform": "Plataforma",
      "nav.overview": "Visão Geral",
      "nav.realms": "Realms",
      "nav.users": "Usuários",
      "nav.access": "Acesso",
      "nav.groups_roles": "Grupos e Papéis",
      "nav.clients": "Clientes",
      "nav.client_scopes": "Client Scopes",
      "nav.identity_providers": "Federação e IdPs",
      "nav.security": "Segurança",
      "nav.my_account": "Conta",
      "topbar.signed_in": "Conectado",
      "subnav.caption": "Seções do módulo",
      "sub.oidc_saml": "OIDC e SAML",
      "sub.oidc_saml_desc": "Apps, metadados e políticas",
      "sub.client_scopes": "Client Scopes",
      "sub.client_scopes_desc": "Padrão e opcionais",
      "sub.federation": "Federação e IdPs",
      "sub.federation_desc": "OIDC, Social e SAML 2.0",
      "sub.audit_keys": "Auditoria e Chaves",
      "sub.audit_keys_desc": "Sessões, eventos e JWKS",
      "sub.ai_agents": "Agentes de IA",
      "sub.ai_agents_desc": "Kill switch e concessões",
      "sub.integrations": "API Keys, SCIM e SSF",
      "sub.integrations_desc": "Tokens e streams",
      "sub.ui_studio": "Estúdio de UI",
      "sub.ui_studio_desc": "Temas, CSS e templates",
      "groups.heading": "Hierarquia de Grupos",
      "groups.create": "Criar Grupo",
      "roles.heading": "Papéis do Realm",
      "roles.create": "Criar Papel",
      "scopes.create": "Criar Escopo de Cliente",
      "scopes.submit": "Criar Escopo",
      "scopes.list": "Escopos de Cliente do Realm",
      "idp.oidc_heading": "Provedores de Identidade OIDC e Sociais",
      "idp.create_oidc": "Adicionar Provedor",
      "idp.saml_idp_heading": "Provedores de Identidade SAML 2.0 (Upstream)",
      "idp.create_saml_idp": "Adicionar Provedor SAML 2.0",
      "idp.saml_sp_heading": "Provedores de Serviço SAML 2.0 (Clientes SP)",
      "idp.create_saml_sp": "Registrar Cliente SP SAML",
      "nav.security_audit": "Auditoria e Chaves",
      "nav.agents": "Agentes de IA",
      "nav.integrations": "API Keys, SCIM e SSF",
      "nav.ui_studio": "Estúdio de UI",
      "common.refresh": "Atualizar",
      "common.dismiss": "Fechar",
      "common.copy": "Copiar",
      "common.cancel": "Cancelar",
      "common.create": "Criar",
      "common.search": "Buscar",
      "common.close": "Fechar",
      "theme.auto": "Auto",
      "theme.dark": "Escuro",
      "theme.light": "Claro",
      "theme.label_prefix": "Tema",
      "users.directory": "Diretório de Usuários do Realm",
      "users.create": "Criar Usuário",
      "users.create_submit": "Criar Usuário",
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
      "realms.org_heading": "Overrides da Organização e Slug do Realm",
      "realms.save_slug": "Definir Slug do Realm",
      "realms.org_help": "Overrides por organização (customDomain, fapiProfile, registrationPolicy, TTLs, signingAlgorithm). Somente operadores.",
      "realms.save_org": "Salvar Overrides da Organização",
      "realms.reset_org": "Remover Overrides",
      "settings.heading": "Configurações da Implantação (Operadores)",
      "settings.help": "Todas as configurações de execução ficam no armazenamento configurado e são validadas ao salvar.",
      "settings.save": "Salvar Configurações",
      "members.invite": "Convidar Membro",
      "members.send_invite": "Criar Convite",
      "members.heading": "Membros da Organização",
      "members.invitations": "Convites Abertos",
      "members.sessions": "Sessões Ativas",
      "clients.create": "Registrar Cliente OAuth / OIDC",
      "clients.desktop_preset": "Preset App Desktop (PKCE)",
      "clients.name": "Nome do Cliente",
      "clients.auth": "Método de Autenticação",
      "clients.app_type": "Tipo de Aplicação",
      "clients.redirects": "URIs de Redirecionamento (separados por vírgula)",
      "clients.scopes": "Escopos (separados por espaço)",
      "clients.submit": "Criar Cliente",
      "clients.list": "Clientes Registrados",
      "resources.create": "Registrar Recurso Protegido (RFC 8707)",
      "resources.submit": "Registrar",
      "audit.heading": "Log de Auditoria de Segurança",
      "audit.keys_heading": "Chaves de Assinatura (JWKS)",
      "audit.logout_all": "Encerrar Todas",
      "agents.list": "Agentes de IA Registrados",
      "agents.help": "Agentes são identidades próprias com responsável humano, teto de escopos/recursos, tokens DPoP e kill switch imediato.",
      "apikeys.create": "Criar Chave de API da Organização",
      "apikeys.submit": "Emitir Chave",
      "scim.create": "Emitir Token SCIM 2.0",
      "scim.submit": "Emitir Token SCIM",
      "ssf.heading": "Shared Signals Framework (SSF 1.0)",
      "ssf.rotate_key": "Rotacionar Chave SET",
      "theme.studio": "Estúdio de UI Hospedada",
      "theme.scope_org": "Organização Atual",
      "theme.scope_global": "Padrão Global (Operadores)",
      "theme.display_name": "Nome de Exibição",
      "theme.layout": "Layout",
      "theme.font": "Família Tipográfica",
      "theme.radius": "Raio (0–32px)",
      "theme.social_proof": "Frase / Social Proof",
      "theme.light_colors": "Paleta Clara (#hex)",
      "theme.dark_colors": "Paleta Escura (#hex)",
      "theme.asset_bindings": "Assets de Marca (Logo, Favicon, Fundo, Fonte)",
      "theme.footer_links": "Links de Rodapé (até 6 URLs https)",
      "theme.add_link": "Adicionar Link",
      "theme.save": "Salvar Tema",
      "theme.refresh_preview": "Atualizar Prévia",
      "theme.preview": "Prévia ao Vivo da Página Hospedada",
      "studio.tab_theme": "Tema",
      "studio.tab_assets": "Assets",
      "studio.tab_css": "CSS Customizado",
      "studio.tab_templates": "Templates",
      "studio.tab_i18n": "Textos (i18n)",
      "studio.asset_kind": "Tipo de Asset",
      "studio.asset_file": "Arquivo (PNG, JPEG, SVG, WebP, ICO, WOFF2)",
      "studio.upload_asset": "Enviar Asset",
      "studio.css_editor": "CSS customizado (validado no servidor, máx. 64 KiB)",
      "studio.save_css": "Salvar CSS",
      "studio.reset_css": "Resetar CSS",
      "studio.load_template": "Carregar",
      "studio.save_template": "Salvar Template",
      "studio.reset_template": "Resetar Template",
      "studio.locale": "Idioma",
      "studio.save_text": "Salvar Texto",
      "org.create_title": "Criar Organização",
      "org.name": "Nome da Organização",
    },
  };

  const state = {
    lang: localStorage.getItem("hk_console_lang") || ((navigator.language || "").startsWith("pt") ? "pt-BR" : "en"),
    theme: localStorage.getItem("hk_console_theme") || "auto",
    tab: "overview",
    studioTab: "theme",
    clientTab: "settings",
    userTab: "profile",
    pendingRoute: null,
    me: null,
    mfaChallenge: null,
    auditEvents: [],
    uiOverview: null,
    footerLinks: [],
    orgOverrides: {},
    selectedClient: null,
    selectedUser: null,
    selectedGroup: null,
  };

  const $ = (id) => document.getElementById(id);
  const seg = (value) => encodeURIComponent(String(value));

  function t(key) {
    return (I18N[state.lang] && I18N[state.lang][key]) || I18N.en[key] || key;
  }

  function navTitleKey(tab) {
    return `nav.${tab.replace(/-/g, "_")}`;
  }

  function parseDeepLink() {
    const raw = (window.location.hash || "").replace(/^#/, "");
    if (!raw) return null;
    const params = new URLSearchParams(raw);
    const rawSub = (params.get("sub") || "").trim();
    const rawSection = (params.get("section") || "").trim();
    let candidate = rawSection;
    if (rawSub && Object.prototype.hasOwnProperty.call(SUB_SECTION_MAP, rawSub)) {
      candidate = SUB_SECTION_MAP[rawSub];
    } else if (Object.prototype.hasOwnProperty.call(LEGACY_SECTION_MAP, rawSection)) {
      candidate = LEGACY_SECTION_MAP[rawSection];
    }
    const section = ALLOWED_SECTIONS.has(candidate) ? candidate : "overview";
    const realm = (params.get("realm") || "").trim() || null;
    return { section, realm, reauthTried: false };
  }

  function syncHash(tab) {
    const current = parseDeepLink();
    if (current && current.section === tab && !current.realm) return;
    const target = `#section=${encodeURIComponent(tab)}`;
    if (window.location.hash !== target) {
      history.replaceState(null, "", target);
    }
  }

  function applyThemeLabels() {
    const nextTheme = state.theme === "dark" ? "light" : state.theme === "light" ? "auto" : "dark";
    $("theme-toggle").textContent = t(`theme.${nextTheme}`);
    $("auth-theme-toggle").textContent = `${t("theme.label_prefix")}: ${t(`theme.${state.theme}`)}`;
  }

  function applyI18n() {
    document.documentElement.lang = state.lang;
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      node.textContent = t(node.getAttribute("data-i18n"));
    });
    const nextLang = state.lang === "en" ? "PT-BR" : "EN";
    $("lang-toggle").textContent = nextLang;
    $("auth-lang-toggle").textContent = nextLang;
    applyThemeLabels();
    updatePageHeader();
  }

  function applyTheme() {
    document.documentElement.setAttribute("data-theme", state.theme);
    applyThemeLabels();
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
    node.className = isErr ? "hk-toast hk-toast-err" : "hk-toast";
    node.textContent = msg;
    $("toast-region").appendChild(node);
    setTimeout(() => node.remove(), 4200);
  }

  function clearSecrets() {
    $("secret-banner-title").textContent = "";
    $("secret-banner-value").textContent = "";
    $("secret-banner").hidden = true;
  }

  function clearSectionBanners() {
    $("section-error-text").textContent = "";
    $("section-error-banner").hidden = true;
    $("without-effect-text").textContent = "";
    $("without-effect-banner").hidden = true;
  }

  function showSecret(title, value) {
    $("secret-banner-title").textContent = title;
    $("secret-banner-value").textContent = value;
    $("secret-banner").hidden = false;
  }

  function showWithoutEffect(headerValue) {
    if (!headerValue) return;
    $("without-effect-text").textContent = `Stored-only fields on this server: ${headerValue}`;
    $("without-effect-banner").hidden = false;
  }

  function showSectionNotice(title, message) {
    $("section-error-title").textContent = title;
    $("section-error-text").textContent = message;
    $("section-error-banner").hidden = false;
  }

  function setNavBadge(id, count) {
    const node = $(id);
    if (!node) return;
    if (typeof count === "number" && count > 0) {
      node.textContent = String(count);
      node.hidden = false;
    } else {
      node.textContent = "";
      node.hidden = true;
    }
  }

  function b64uToBytes(s) {
    const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64u(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({ Accept: "application/json" }, opts.headers || {});
    let body = opts.body;
    const isBinary = body instanceof ArrayBuffer || body instanceof Uint8Array || body instanceof Blob;
    if (body !== undefined && typeof body !== "string" && !isBinary) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(body);
    }
    const res = await fetch(path, Object.assign({ credentials: "same-origin" }, opts, { headers, body }));
    const withoutEffect = res.headers.get("Hekatekey-Without-Effect");
    if (withoutEffect) showWithoutEffect(withoutEffect);

    if (res.status === 204) return null;
    const contentType = res.headers.get("content-type") || "";
    const text = await res.text();
    let json = null;
    if (contentType.includes("application/json") || (text && (text.startsWith("{") || text.startsWith("[")))) {
      try {
        json = JSON.parse(text);
      } catch (_) {
        json = null;
      }
    }
    if (!res.ok) {
      const msg = (json && (json.error || json.error_description || json.message)) || text || `HTTP ${res.status}`;
      const err = new Error(msg);
      err.status = res.status;
      err.payload = json;
      const needsFreshSignIn =
        res.status === 401 ||
        (res.status === 403 && json && json.code === "sign_in_again");
      if (needsFreshSignIn && state.me && !opts.skipAuthRedirect) {
        state.pendingRoute = {
          section: state.tab,
          realm: state.me.organization ? state.me.organization.organizationId : null,
          reauthTried: false,
        };
        showAuth(res.status === 403 ? t("auth.reauth_required") : t("auth.session_expired"));
      }
      throw err;
    }
    return opts.rawText ? text : (json !== null ? json : text);
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleString(state.lang);
    } catch (_) {
      return String(iso);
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
      wrap.appendChild(el("p", { class: "hk-muted", text: emptyText }));
      return;
    }
    const thead = el("thead", null, [el("tr", null, headers.map((h) => el("th", { text: h })))]);
    const tbody = el("tbody", null, rows.map((cols) => el("tr", null, cols.map((cell) => el("td", null, [cell])))));
    wrap.appendChild(el("table", { class: "hk-table" }, [thead, tbody]));
  }

  function renderErrorIn(containerId, err) {
    const wrap = $(containerId);
    wrap.textContent = "";
    const label = err.status === 403
      ? `Restricted (HTTP 403): ${err.message}`
      : err.status === 404 || err.status === 501
        ? `Unavailable on this server (HTTP ${err.status}): ${err.message}`
        : `Error (HTTP ${err.status || "?"}): ${err.message}`;
    wrap.appendChild(el("p", { class: "hk-muted", text: label }));
  }

  function badge(text, tone = "") {
    const cls = tone ? `hk-badge hk-badge-${tone}` : "hk-badge";
    return el("span", { class: cls, text });
  }

  function updatePageHeader() {
    const mod = MODULE_FOR_TAB[state.tab] || "overview";
    $("page-title").textContent = t(navTitleKey(state.tab));
    const orgMeta = state.me && state.me.organization
      ? `${state.me.organization.name} · ${state.me.organization.role}`
      : "";
    const modTitle = mod === "clients" ? t("nav.clients") : mod === "security" ? t("nav.security") : "";
    $("page-subtitle").textContent = modTitle && orgMeta ? `${modTitle} · ${orgMeta}` : orgMeta;
    $("sidebar-realm-label").textContent = state.me && state.me.organization
      ? state.me.organization.name
      : "";
    if ($("subnav-module-label")) {
      $("subnav-module-label").textContent = modTitle;
    }
  }

  function clearSensitiveInputs() {
    [
      "login-password",
      "mfa-code",
      "unseal-passphrase",
      "new-user-password",
      "user-reset-password-val",
      "idp-client-secret",
    ].forEach((id) => {
      const node = $(id);
      if (node) node.value = "";
    });
  }

  function switchTab(tab, updateHash = true) {
    const mapped = Object.prototype.hasOwnProperty.call(LEGACY_SECTION_MAP, tab)
      ? LEGACY_SECTION_MAP[tab]
      : tab;
    const safeTab = ALLOWED_SECTIONS.has(mapped) ? mapped : "overview";
    state.tab = safeTab;
    const activeModule = MODULE_FOR_TAB[safeTab] || "overview";
    clearSecrets();
    clearSectionBanners();
    document.querySelectorAll(".hk-nav-item").forEach((b) => {
      const active = b.dataset.module === activeModule;
      b.classList.toggle("is-active", active);
      if (active) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    const subnav = $("module-subnav");
    const hasSubnav = activeModule === "clients" || activeModule === "security";
    subnav.hidden = !hasSubnav;
    $("subnav-clients").hidden = activeModule !== "clients";
    $("subnav-security").hidden = activeModule !== "security";
    document.querySelectorAll(".hk-subnav-item").forEach((b) => {
      const active = b.dataset.tab === safeTab;
      b.classList.toggle("is-active", active);
      if (active) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    document.querySelectorAll(".hk-tab").forEach((s) => {
      s.hidden = s.id !== `tab-${safeTab}`;
    });
    if (updateHash) syncHash(safeTab);
    updatePageHeader();
    loadActiveTab();
  }

  function switchStudioTab(subtab) {
    state.studioTab = subtab;
    document.querySelectorAll(".hk-subtab[data-studio-tab]").forEach((b) => {
      const active = b.dataset.studioTab === subtab;
      b.classList.toggle("is-active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".hk-studio-panel").forEach((p) => {
      p.hidden = p.id !== `studio-panel-${subtab}`;
    });
    if (subtab === "css") loadStudioCss();
    if (subtab === "templates") loadStudioTemplateList();
    if (subtab === "i18n") renderI18nOverrides();
  }

  const DEFAULT_PALETTE_PREVIEW = {
    "color-light": {
      primary: "#1f3f8f",
      onPrimary: "#ffffff",
      accent: "#b88a44",
      background: "#f7f4ee",
      surface: "#ffffff",
      text: "#1c1a17",
      muted: "#767067",
      border: "#d8d3c9",
      danger: "#9c2b21",
    },
    "color-dark": {
      primary: "#9fb6ea",
      onPrimary: "#0d0d0f",
      accent: "#d5aa67",
      background: "#0d0d0f",
      surface: "#15161a",
      text: "#f7f4ee",
      muted: "#8a857c",
      border: "#2c2d33",
      danger: "#f08b82",
    },
  };

  function syncColorFieldState(prefix, field) {
    const textInput = $(`${prefix}-${field}`);
    const picker = $(`${prefix}-pick-${field}`);
    const clearBtn = $(`${prefix}-clear-${field}`);
    if (!textInput || !picker) return;
    const raw = textInput.value.trim();
    const isSet = /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/.test(raw);
    picker.classList.toggle("is-unset", !isSet);
    if (clearBtn) clearBtn.hidden = !raw;
    if (/^#[0-9a-fA-F]{6}$/.test(raw)) {
      picker.value = raw;
    } else if (/^#[0-9a-fA-F]{3}$/.test(raw)) {
      picker.value = `#${raw[1]}${raw[1]}${raw[2]}${raw[2]}${raw[3]}${raw[3]}`;
    } else {
      picker.value = (DEFAULT_PALETTE_PREVIEW[prefix] && DEFAULT_PALETTE_PREVIEW[prefix][field]) || "#1f3f8f";
    }
  }

  function buildColorInputs() {
    const build = (containerId, prefix) => {
      const container = $(containerId);
      container.textContent = "";
      COLOR_FIELDS.forEach((field) => {
        const defaultHex = (DEFAULT_PALETTE_PREVIEW[prefix] && DEFAULT_PALETTE_PREVIEW[prefix][field]) || "#1f3f8f";
        const textInput = el("input", {
          id: `${prefix}-${field}`,
          class: "hk-input hk-input-mono",
          type: "text",
          placeholder: "default",
          "data-color-field": field,
        });
        const picker = el("input", {
          id: `${prefix}-pick-${field}`,
          class: "hk-color-picker is-unset",
          type: "color",
          value: defaultHex,
          "aria-label": `${prefix} ${field}`,
        });
        const clearBtn = el("button", {
          id: `${prefix}-clear-${field}`,
          class: "hk-color-clear",
          type: "button",
          title: `Reset ${field} to default`,
          "aria-label": `Reset ${field} to default`,
          text: "×",
          hidden: true,
        });
        picker.addEventListener("input", () => {
          textInput.value = picker.value;
          syncColorFieldState(prefix, field);
        });
        textInput.addEventListener("input", () => syncColorFieldState(prefix, field));
        clearBtn.addEventListener("click", () => {
          textInput.value = "";
          syncColorFieldState(prefix, field);
        });
        container.appendChild(
          el("div", { class: "hk-color-field" }, [
            el("label", { class: "hk-label", for: `${prefix}-${field}`, text: field }),
            el("div", { class: "hk-color-row" }, [picker, textInput, clearBtn]),
          ])
        );
      });
    };
    build("theme-light-colors", "color-light");
    build("theme-dark-colors", "color-dark");
  }

  function showAuth(message = "") {
    clearSecrets();
    clearSectionBanners();
    clearSensitiveInputs();
    state.me = null;
    state.mfaChallenge = null;
    state.uiOverview = null;
    state.auditEvents = [];
    state.selectedClient = null;
    state.selectedUser = null;
    state.selectedGroup = null;
    $("client-inspector").hidden = true;
    $("user-inspector").hidden = true;
    $("group-inspector").hidden = true;
    $("app-view").hidden = true;
    $("auth-view").hidden = false;
    $("login-form").hidden = false;
    $("mfa-form").hidden = true;
    if (message) {
      $("auth-error").textContent = message;
      $("auth-error").hidden = false;
    } else {
      $("auth-error").textContent = "";
      $("auth-error").hidden = true;
    }
  }

  async function applyPendingRoute(me) {
    const target = state.pendingRoute || parseDeepLink();
    state.pendingRoute = null;
    if (!target) {
      switchTab(state.tab, true);
      return;
    }
    if (target.realm) {
      const wanted = target.realm.toLowerCase();
      const match = (me.organizations || []).find((o) =>
        (o.organizationId && o.organizationId.toLowerCase() === wanted) ||
        (o.slug && o.slug.toLowerCase() === wanted) ||
        (o.name && o.name.toLowerCase() === wanted)
      );
      if (!match) {
        // Never silently land on a sensitive section in the wrong organization.
        switchTab("overview", true);
        showSectionNotice(
          "Requested organization unavailable",
          `The requested organization "${target.realm}" is not available in this session. Staying in ${me.organization.name}.`
        );
        return;
      }
      if (match.organizationId !== me.organization.organizationId) {
        try {
          const switched = await api("/auth/switch-organization", {
            method: "POST",
            body: { organizationId: match.organizationId },
            skipAuthRedirect: true,
          });
          state.pendingRoute = { section: target.section, realm: null, reauthTried: false };
          enterApp(switched);
          return;
        } catch (err) {
          const isSignInAgain = err.status === 401 || (err.status === 403 && err.payload && err.payload.code === "sign_in_again");
          if (isSignInAgain && !target.reauthTried) {
            state.pendingRoute = { section: target.section, realm: target.realm, reauthTried: true };
            showAuth(t("auth.reauth_required"));
            return;
          }
          switchTab("overview", true);
          showSectionNotice("Organization switch refused", err.message);
          return;
        }
      }
    }
    switchTab(target.section, true);
  }

  function enterApp(me) {
    clearSecrets();
    clearSectionBanners();
    clearSensitiveInputs();
    state.mfaChallenge = null;
    state.me = me;
    state.uiOverview = null;
    state.selectedClient = null;
    state.selectedUser = null;
    state.selectedGroup = null;
    $("client-inspector").hidden = true;
    $("user-inspector").hidden = true;
    $("group-inspector").hidden = true;
    $("auth-view").hidden = true;
    $("app-view").hidden = false;
    $("user-email").textContent = me.user.email || me.user.userId;
    $("user-role").textContent = me.organization.role;

    const sel = $("org-select");
    sel.textContent = "";
    (me.organizations || []).forEach((o) => {
      const opt = el("option", { value: o.organizationId, text: o.name });
      if (o.organizationId === me.organization.organizationId) opt.selected = true;
      sel.appendChild(opt);
    });

    applyPendingRoute(me);
  }

  async function boot() {
    buildColorInputs();
    applyTheme();
    applyI18n();
    state.pendingRoute = parseDeepLink();
    try {
      const me = await api("/auth/me", { skipAuthRedirect: true });
      enterApp(me);
    } catch (_) {
      showAuth();
    }
  }

  async function loadActiveTab() {
    if (!state.me) return;
    const loaders = {
      overview: loadOverview,
      realms: loadRealmsAndSettings,
      users: loadUsers,
      "groups-roles": loadGroupsAndRoles,
      clients: loadClientsAndResources,
      "client-scopes": loadClientScopes,
      "identity-providers": loadIdentityProviders,
      "security-audit": loadSecurityAudit,
      agents: loadAgents,
      integrations: loadIntegrations,
      "ui-studio": loadThemeStudio,
    };
    const fn = loaders[state.tab];
    if (fn) await fn();
  }

  async function settled(promise) {
    try {
      return { ok: true, value: await promise };
    } catch (err) {
      return { ok: false, error: err };
    }
  }

  async function loadOverview() {
    const orgId = seg(state.me.organization.organizationId);
    const [seal, keys, members, clients, apikeys, agents, resources] = await Promise.all([
      settled(api("/admin/seal")),
      settled(api("/auth/signing-keys")),
      settled(api("/organizations/current/members")),
      settled(api(`/admin/organizations/${orgId}/clients`)),
      settled(api("/organizations/current/api-keys")),
      settled(api("/organizations/current/agents")),
      settled(api("/organizations/current/resources")),
    ]);

    $("kpi-members").textContent = members.ok ? String(members.value.length) : "—";
    $("kpi-clients").textContent = clients.ok ? String(clients.value.length) : "—";
    $("kpi-apikeys").textContent = apikeys.ok ? String(apikeys.value.filter((k) => !k.revokedAt).length) : "—";
    $("kpi-agents").textContent = agents.ok ? String(agents.value.length) : "—";
    $("kpi-resources").textContent = resources.ok ? String(resources.value.length) : "—";
    $("kpi-keys").textContent = keys.ok ? String(keys.value.length) : "—";

    setNavBadge("badge-users", members.ok ? members.value.length : 0);
    setNavBadge("badge-clients", clients.ok ? clients.value.length : 0);
    setNavBadge("badge-security", (keys.ok ? keys.value.length : 0) + (agents.ok ? agents.value.length : 0));

    const sealBadge = $("seal-badge");
    if (seal.ok) {
      sealBadge.textContent = seal.value.sealed ? "Sealed" : "Unsealed";
      sealBadge.className = seal.value.sealed ? "hk-pill-status hk-badge-gold" : "hk-pill-status hk-badge-ok";
      $("seal-description").textContent = seal.value.sealed
        ? "Signing keys are sealed. Provide the unseal passphrase to issue tokens."
        : `Unsealed (${seal.value.provider || "passphrase"}). Token issuance and signing key rotation are active.`;
      $("unseal-form").hidden = !seal.value.sealed;
    } else if (seal.error.status === 403) {
      sealBadge.textContent = state.me.organization.role;
      sealBadge.className = "hk-pill-status";
      $("seal-description").textContent = "Platform operator role required to inspect or unseal the root key.";
      $("unseal-form").hidden = true;
    } else {
      sealBadge.textContent = `Seal HTTP ${seal.error.status || "?"}`;
      sealBadge.className = "hk-pill-status hk-badge-danger";
      $("seal-description").textContent = seal.error.message;
      $("unseal-form").hidden = true;
    }

    if (keys.ok) {
      renderTable(
        "signing-keys-list",
        ["KID", "Alg", "State", "Activated"],
        keys.value.map((k) => [
          el("code", { text: k.kid }),
          (k.alg || "").startsWith("ML-DSA")
            ? el("span", { class: "hk-btn-row" }, [k.alg, badge("PQC", "ok")])
            : k.alg,
          badge(k.state, k.state === "active" ? "ok" : "gold"),
          k.activatedAt ? fmtDate(k.activatedAt) : `from ${fmtDate(k.activateAfter)}`,
        ]),
        "No signing keys minted yet. Click Rotate Keys or issue a token to initialize the key set."
      );
    } else {
      renderErrorIn("signing-keys-list", keys.error);
    }

    const origin = window.location.origin;
    const rawOrgId = state.me.organization.organizationId;
    const ep = $("endpoints-list");
    ep.textContent = "";
    [
      ["OIDC Discovery", `${origin}/.well-known/openid-configuration`],
      ["OAuth Metadata", `${origin}/.well-known/oauth-authorization-server`],
      ["JWKS", `${origin}/.well-known/jwks.json`],
      ["Token Endpoint", `${origin}/oauth/token`],
      ["Authorize", `${origin}/oauth/authorize`],
      ["SCIM 2.0 Base", `${origin}/scim/v2/${rawOrgId}`],
      ["OpenAPI Spec", `${origin}/openapi.json`],
    ].forEach(([k, v]) => {
      ep.appendChild(el("dt", { text: k }));
      ep.appendChild(el("dd", { text: v }));
    });
  }

  function populateOrgStructured(overrides, disabled) {
    const ov = overrides || {};
    $("org-ov-custom-domain").value = ov.customDomain || "";
    $("org-ov-fapi").value = ov.fapiProfile || "";
    $("org-ov-reg-policy").value = ov.registrationPolicy || "";
    $("org-ov-signing-alg").value = ov.signingAlgorithm || "";
    $("org-ov-session-ttl").value = ov.sessionTtlHours != null ? String(ov.sessionTtlHours) : "";
    $("org-ov-access-ttl").value = ov.accessTokenTtlSeconds != null ? String(ov.accessTokenTtlSeconds) : "";
    $("org-ov-mfa-ttl").value = ov.mfaChallengeTtlSeconds != null ? String(ov.mfaChallengeTtlSeconds) : "";
    $("org-ov-token-exchange").value = ov.tokenExchangeEnabled === true ? "true" : ov.tokenExchangeEnabled === false ? "false" : "";
    $("org-ov-impersonation").value = ov.allowImpersonation === true ? "true" : ov.allowImpersonation === false ? "false" : "";
    [
      "org-ov-custom-domain",
      "org-ov-fapi",
      "org-ov-reg-policy",
      "org-ov-signing-alg",
      "org-ov-session-ttl",
      "org-ov-access-ttl",
      "org-ov-mfa-ttl",
      "org-ov-token-exchange",
      "org-ov-impersonation",
    ].forEach((id) => { $(id).disabled = disabled; });
  }

  function mergeOrgStructuredInto(base) {
    const out = Object.assign({}, base || {});
    const setStr = (key, val) => {
      const s = val.trim();
      if (s) out[key] = s;
      else delete out[key];
    };
    const setInt = (key, val) => {
      const s = val.trim();
      if (s !== "") out[key] = Number(s);
      else delete out[key];
    };
    const setBool = (key, val) => {
      if (val === "true") out[key] = true;
      else if (val === "false") out[key] = false;
      else delete out[key];
    };
    setStr("customDomain", $("org-ov-custom-domain").value);
    setStr("fapiProfile", $("org-ov-fapi").value);
    setStr("registrationPolicy", $("org-ov-reg-policy").value);
    // Only write signingAlgorithm when explicitly chosen so servers without per-realm
    // signingAlgorithm support are not rejected by deny_unknown_fields.
    const alg = $("org-ov-signing-alg").value.trim();
    if (alg) out.signingAlgorithm = alg;
    else if (Object.prototype.hasOwnProperty.call(out, "signingAlgorithm")) delete out.signingAlgorithm;
    setInt("sessionTtlHours", $("org-ov-session-ttl").value);
    setInt("accessTokenTtlSeconds", $("org-ov-access-ttl").value);
    setInt("mfaChallengeTtlSeconds", $("org-ov-mfa-ttl").value);
    setBool("tokenExchangeEnabled", $("org-ov-token-exchange").value);
    setBool("allowImpersonation", $("org-ov-impersonation").value);
    return out;
  }

  async function loadRealmsAndSettings() {
    const orgId = seg(state.me.organization.organizationId);
    const [orgSettings, globalSettings] = await Promise.all([
      settled(api(`/admin/organizations/${orgId}/settings`)),
      settled(api("/admin/settings")),
    ]);

    if (orgSettings.ok) {
      state.orgOverrides = orgSettings.value.overrides || {};
      $("org-settings-version").textContent = `v${orgSettings.value.version}`;
      $("org-settings-json").value = JSON.stringify(state.orgOverrides, null, 2);
      populateOrgStructured(state.orgOverrides, false);
      $("org-settings-json").disabled = false;
      $("org-settings-save").disabled = false;
      $("org-settings-reset").disabled = false;
    } else {
      state.orgOverrides = {};
      const st = orgSettings.error.status;
      $("org-settings-version").textContent = `HTTP ${st || "?"}`;
      $("org-settings-json").value = st === 403
        ? `Platform operator permissions required (HTTP 403: ${orgSettings.error.message}).`
        : `Unable to load organization overrides (HTTP ${st || "?"}: ${orgSettings.error.message}).`;
      populateOrgStructured({}, true);
      $("org-settings-json").disabled = true;
      $("org-settings-save").disabled = true;
      $("org-settings-reset").disabled = true;
    }

    if (globalSettings.ok) {
      $("settings-version").textContent = `v${globalSettings.value.version}`;
      $("settings-json").value = JSON.stringify(globalSettings.value.settings, null, 2);
      $("settings-json").disabled = false;
      $("settings-save").disabled = false;
    } else {
      const st = globalSettings.error.status;
      $("settings-version").textContent = `HTTP ${st || "?"}`;
      $("settings-json").value = st === 403
        ? `Platform operator permissions required (HTTP 403: ${globalSettings.error.message}).`
        : `Unable to load deployment settings (HTTP ${st || "?"}: ${globalSettings.error.message}).`;
      $("settings-json").disabled = true;
      $("settings-save").disabled = true;
    }
  }

  function switchUserTab(tab) {
    state.userTab = tab;
    document.querySelectorAll(".hk-user-subtab").forEach((b) => {
      const active = b.dataset.userTab === tab;
      b.classList.toggle("is-active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".hk-user-panel").forEach((p) => {
      p.hidden = p.id !== `user-panel-${tab}`;
    });
  }

  async function openUserInspector(userId) {
    const orgId = seg(state.me.organization.organizationId);
    const uid = seg(userId);
    const [userRes, credsRes, sessRes, groupsRes, rolesRes, allGroupsRes, allRolesRes] = await Promise.all([
      settled(api(`/admin/realms/${orgId}/users/${uid}`)),
      settled(api(`/admin/realms/${orgId}/users/${uid}/credentials`)),
      settled(api(`/admin/realms/${orgId}/users/${uid}/sessions`)),
      settled(api(`/admin/realms/${orgId}/users/${uid}/groups`)),
      settled(api(`/admin/realms/${orgId}/users/${uid}/role-mappings/realm`)),
      settled(api(`/admin/realms/${orgId}/groups`)),
      settled(api(`/admin/realms/${orgId}/roles`)),
    ]);
    if (!userRes.ok) {
      toast(userRes.error.message, true);
      return;
    }
    const u = userRes.value;
    state.selectedUser = { id: u.id, data: u, allRoles: allRolesRes.ok ? allRolesRes.value : [] };
    $("user-inspector").hidden = false;
    $("user-inspector-title").textContent = u.username || u.email || u.id;
    $("user-inspector-subtitle").textContent = `${u.email || ""} · ${u.id}`;
    $("edit-user-username").value = u.username || "";
    $("edit-user-email").value = u.email || "";
    $("edit-user-first").value = u.firstName || "";
    $("edit-user-last").value = u.lastName || "";
    $("edit-user-enabled").checked = u.enabled !== false;
    $("edit-user-verified").checked = u.emailVerified === true;

    if (credsRes.ok) {
      renderTable(
        "user-credentials-table",
        ["Type", "Details", "Created", "Actions"],
        credsRes.value.map((c) => {
          let detail = c.type;
          try {
            const parsed = JSON.parse(c.credentialData || "{}");
            detail = parsed.algorithm || parsed.subType || c.type;
          } catch (_) {}
          return [
            badge(c.type, c.type === "otp" ? "gold" : "ok"),
            el("code", { text: detail }),
            c.createdDate ? fmtDate(new Date(c.createdDate).toISOString()) : "—",
            el("button", {
              class: "hk-btn hk-btn-danger hk-btn-sm",
              type: "button",
              text: "Remove",
              onclick: async () => {
                if (!confirm(`Remove ${c.type} credential for ${u.username}?`)) return;
                try {
                  await api(`/admin/realms/${orgId}/users/${uid}/credentials/${seg(c.id)}`, { method: "DELETE" });
                  toast("Credential removed");
                  openUserInspector(u.id);
                } catch (e) {
                  toast(e.message, true);
                }
              },
            }),
          ];
        }),
        "No stored password or TOTP credentials."
      );
    } else {
      renderErrorIn("user-credentials-table", credsRes.error);
    }

    if (sessRes.ok) {
      renderTable(
        "user-sessions-table",
        ["Session", "IP", "Started", "Last Access"],
        sessRes.value.map((s) => [
          el("code", { text: (s.id || "").slice(0, 14) }),
          s.ipAddress || "—",
          s.start ? fmtDate(new Date(s.start).toISOString()) : "—",
          s.lastAccess ? fmtDate(new Date(s.lastAccess).toISOString()) : "—",
        ]),
        "No active sessions for this user."
      );
    } else {
      renderErrorIn("user-sessions-table", sessRes.error);
    }

    // Group memberships
    const groupSel = $("user-add-group-select");
    groupSel.textContent = "";
    groupSel.appendChild(el("option", { value: "", text: "— select group —" }));
    if (allGroupsRes.ok) {
      const flatten = (list) => list.flatMap((g) => [g, ...flatten(g.subGroups || [])]);
      flatten(allGroupsRes.value).forEach((g) => {
        groupSel.appendChild(el("option", { value: g.id, text: g.path || g.name }));
      });
    }
    if (groupsRes.ok) {
      renderTable(
        "user-groups-table",
        ["Group", "Path", "Actions"],
        groupsRes.value.map((g) => [
          g.name,
          el("code", { text: g.path || `/${g.name}` }),
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "Leave",
            onclick: async () => {
              try {
                await api(`/admin/realms/${orgId}/users/${uid}/groups/${seg(g.id)}`, { method: "DELETE" });
                toast("Removed from group");
                openUserInspector(u.id);
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ]),
        "Not a member of any group."
      );
    } else {
      renderErrorIn("user-groups-table", groupsRes.error);
    }

    // Realm roles
    const roleSel = $("user-add-role-select");
    roleSel.textContent = "";
    roleSel.appendChild(el("option", { value: "", text: "— select role —" }));
    if (allRolesRes.ok) {
      allRolesRes.value.forEach((r) => {
        roleSel.appendChild(el("option", { value: r.name, text: r.name }));
      });
    }
    if (rolesRes.ok) {
      renderTable(
        "user-roles-table",
        ["Role", "Actions"],
        rolesRes.value.map((r) => [
          badge(r.name, "ok"),
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "Remove",
            onclick: async () => {
              try {
                await api(`/admin/realms/${orgId}/users/${uid}/role-mappings/realm`, {
                  method: "DELETE",
                  body: [{ id: r.id, name: r.name }],
                });
                toast("Role removed");
                openUserInspector(u.id);
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ]),
        "No realm roles assigned."
      );
    } else {
      renderErrorIn("user-roles-table", rolesRes.error);
    }
  }

  async function loadUsers() {
    const orgId = seg(state.me.organization.organizationId);
    const q = ($("users-search").value || "").trim();
    const usersPath = q
      ? `/admin/realms/${orgId}/users?search=${encodeURIComponent(q)}`
      : `/admin/realms/${orgId}/users`;
    const [dirUsers, members, invites] = await Promise.all([
      settled(api(usersPath)),
      settled(api("/organizations/current/members")),
      settled(api("/organizations/current/invitations")),
    ]);

    if (dirUsers.ok) {
      renderTable(
        "directory-users-table",
        ["Username", "Email", "Name", "Status", "Verified", "Actions"],
        dirUsers.value.map((u) => [
          el("code", { text: u.username || "—" }),
          u.email || "—",
          [u.firstName, u.lastName].filter(Boolean).join(" ") || "—",
          badge(u.enabled !== false ? "enabled" : "disabled", u.enabled !== false ? "ok" : "danger"),
          u.emailVerified ? badge("verified", "ok") : badge("unverified"),
          el("button", {
            class: "hk-btn hk-btn-secondary hk-btn-sm",
            type: "button",
            text: "Inspect",
            onclick: () => {
              switchUserTab("profile");
              openUserInspector(u.id);
            },
          }),
        ]),
        "No users matching search."
      );
    } else {
      renderErrorIn("directory-users-table", dirUsers.error);
    }

    if (members.ok) {
      setNavBadge("badge-users", members.value.length);
      renderTable(
        "members-table",
        ["Email", "Role", "Status", "Joined", "Actions"],
        members.value.map((m) => {
          const roleSelect = el(
            "select",
            { class: "hk-select hk-select-auto" },
            ["owner", "admin", "member", "viewer"].map((r) => {
              const o = el("option", { value: r, text: r });
              if (r === m.role) o.selected = true;
              return o;
            })
          );
          roleSelect.addEventListener("change", async () => {
            try {
              await api(`/organizations/current/members/${seg(m.userId)}`, {
                method: "PATCH",
                body: { role: roleSelect.value },
              });
              toast("Role updated");
              loadUsers();
            } catch (e) {
              toast(e.message, true);
              loadUsers();
            }
          });
          const actions = el("div", { class: "hk-btn-row" }, [
            el("button", {
              class: "hk-btn hk-btn-secondary hk-btn-sm",
              type: "button",
              text: "Inspect",
              onclick: () => {
                switchUserTab("profile");
                openUserInspector(m.userId);
              },
            }),
            el("button", {
              class: "hk-btn hk-btn-danger hk-btn-sm",
              type: "button",
              text: "Remove",
              onclick: async () => {
                if (!confirm(`Remove ${m.email}?`)) return;
                try {
                  await api(`/organizations/current/members/${seg(m.userId)}`, { method: "DELETE" });
                  toast("Member removed");
                  loadUsers();
                } catch (e) {
                  toast(e.message, true);
                }
              },
            }),
          ]);
          return [
            m.email,
            roleSelect,
            badge(m.status, m.status === "active" ? "ok" : "gold"),
            fmtDate(m.joinedAt),
            actions,
          ];
        })
      );
    } else {
      renderErrorIn("members-table", members.error);
    }

    if (invites.ok) {
      renderTable(
        "invitations-table",
        ["Email", "Role", "State", "Actions"],
        invites.value.map((inv) => [
          inv.email,
          badge(inv.role),
          badge(inv.state, inv.state === "pending" ? "ok" : "gold"),
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "Revoke",
            onclick: async () => {
              try {
                await api(`/organizations/current/invitations/${seg(inv.invitationId)}`, { method: "DELETE" });
                toast("Invitation revoked");
                loadUsers();
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ]),
        "No open invitations."
      );
    } else {
      renderErrorIn("invitations-table", invites.error);
    }
  }

  function switchClientTab(tab) {
    state.clientTab = tab;
    document.querySelectorAll(".hk-client-subtab").forEach((b) => {
      const active = b.dataset.clientTab === tab;
      b.classList.toggle("is-active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".hk-client-panel").forEach((p) => {
      p.hidden = p.id !== `client-panel-${tab}`;
    });
  }

  function splitUriList(raw) {
    return (raw || "")
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  async function openClientInspector(clientId) {
    const orgId = seg(state.me.organization.organizationId);
    const cid = seg(clientId);
    const [clientRes, policyRes, kcListRes, allScopesRes] = await Promise.all([
      settled(api(`/admin/organizations/${orgId}/clients/${cid}`)),
      settled(api(`/admin/oauth-clients/${cid}/policy`)),
      settled(api(`/admin/realms/${orgId}/clients?clientId=${encodeURIComponent(clientId)}`)),
      settled(api(`/admin/realms/${orgId}/client-scopes`)),
    ]);
    if (!clientRes.ok) {
      toast(clientRes.error.message, true);
      return;
    }
    const c = clientRes.value;
    const meta = c.metadata || {};
    const kcEntry = kcListRes.ok && Array.isArray(kcListRes.value) && kcListRes.value[0];
    const kcId = kcEntry ? kcEntry.id : null;
    state.selectedClient = { clientId: c.clientId, kcId, metadata: meta };

    $("client-inspector").hidden = false;
    $("client-inspector-title").textContent = meta.client_name || c.clientId;
    $("client-inspector-subtitle").textContent = c.clientId;
    $("edit-client-name").value = meta.client_name || "";
    $("edit-client-auth").value = meta.token_endpoint_auth_method || "client_secret_basic";
    $("edit-client-app-type").value = meta.application_type || "web";
    $("edit-client-scopes").value = meta.scope || "";
    $("edit-client-redirects").value = (meta.redirect_uris || []).join("\n");
    $("edit-client-post-logout").value = (meta.post_logout_redirect_uris || []).join("\n");
    const grants = new Set(meta.grant_types || []);
    $("edit-grant-auth-code").checked = grants.has("authorization_code");
    $("edit-grant-refresh").checked = grants.has("refresh_token");
    $("edit-grant-cc").checked = grants.has("client_credentials");
    $("edit-grant-device").checked = grants.has("urn:ietf:params:oauth:grant-type:device_code");
    $("edit-client-fc-logout").value = meta.frontchannel_logout_uri || "";
    $("edit-client-bc-logout").value = meta.backchannel_logout_uri || "";

    // Policy sub-tab
    const policyDisabled = !policyRes.ok;
    const notice = $("client-policy-notice");
    if (policyRes.ok) {
      const p = policyRes.value || {};
      notice.hidden = true;
      $("policy-first-party").checked = p.firstParty === true;
      $("policy-require-pkce").checked = p.requirePkce !== false;
      $("policy-all-orgs").checked = p.allOrganizations === true;
      $("policy-fapi").value = p.fapiProfile || "";
      $("policy-headless-uri").value = p.headlessLoginUri || "";
      $("policy-web-origins").value = (p.webOrigins || []).join(", ");
    } else {
      notice.textContent = `Provider policy restricted (HTTP ${policyRes.error.status || "?"}): ${policyRes.error.message}`;
      notice.hidden = false;
    }
    [
      "policy-first-party",
      "policy-require-pkce",
      "policy-all-orgs",
      "policy-fapi",
      "policy-headless-uri",
      "policy-web-origins",
      "client-policy-save",
    ].forEach((id) => { $(id).disabled = policyDisabled; });

    // Scopes & Roles sub-tab
    const scopeSel = $("client-scope-select");
    scopeSel.textContent = "";
    scopeSel.appendChild(el("option", { value: "", text: "— select scope —" }));
    if (allScopesRes.ok) {
      allScopesRes.value.forEach((sc) => {
        scopeSel.appendChild(el("option", { value: sc.id, text: sc.name }));
      });
    }
    if (kcId) {
      const [defRes, optRes, rolesRes] = await Promise.all([
        settled(api(`/admin/realms/${orgId}/clients/${seg(kcId)}/default-client-scopes`)),
        settled(api(`/admin/realms/${orgId}/clients/${seg(kcId)}/optional-client-scopes`)),
        settled(api(`/admin/realms/${orgId}/clients/${seg(kcId)}/roles`)),
      ]);
      const rows = [];
      if (defRes.ok) {
        defRes.value.forEach((sc) => rows.push({ sc, kind: "default" }));
      }
      if (optRes.ok) {
        optRes.value.forEach((sc) => rows.push({ sc, kind: "optional" }));
      }
      renderTable(
        "client-scopes-table",
        ["Scope", "Kind", "Actions"],
        rows.map(({ sc, kind }) => [
          el("code", { text: sc.name }),
          badge(kind, kind === "default" ? "ok" : "gold"),
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "Detach",
            onclick: async () => {
              const pathKind = kind === "default" ? "default-client-scopes" : "optional-client-scopes";
              try {
                await api(`/admin/realms/${orgId}/clients/${seg(kcId)}/${pathKind}/${seg(sc.id)}`, { method: "DELETE" });
                toast("Scope detached");
                openClientInspector(c.clientId);
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ]),
        "No client scopes attached."
      );

      if (rolesRes.ok) {
        renderTable(
          "client-roles-table",
          ["Role", "Actions"],
          rolesRes.value.map((r) => [
            badge(r.name, "ok"),
            el("button", {
              class: "hk-btn hk-btn-danger hk-btn-sm",
              type: "button",
              text: "Delete",
              onclick: async () => {
                try {
                  await api(`/admin/realms/${orgId}/clients/${seg(kcId)}/roles/${seg(r.name)}`, { method: "DELETE" });
                  toast("Client role deleted");
                  openClientInspector(c.clientId);
                } catch (e) {
                  toast(e.message, true);
                }
              },
            }),
          ]),
          "No client roles defined."
        );
      } else {
        renderErrorIn("client-roles-table", rolesRes.error);
      }
    }
  }

  async function loadClientsAndResources() {
    const orgId = seg(state.me.organization.organizationId);
    const [clients, resources] = await Promise.all([
      settled(api(`/admin/organizations/${orgId}/clients`)),
      settled(api("/organizations/current/resources")),
    ]);

    if (clients.ok) {
      setNavBadge("badge-clients", clients.value.length);
      renderTable(
        "clients-table",
        ["Client ID", "Name", "Auth", "Grants", "Actions"],
        clients.value.map((c) => {
          const meta = c.metadata || {};
          const actions = el("div", { class: "hk-btn-row" }, [
            el("button", {
              class: "hk-btn hk-btn-secondary hk-btn-sm",
              type: "button",
              text: "Edit",
              onclick: () => {
                switchClientTab("settings");
                openClientInspector(c.clientId);
              },
            }),
            c.hasSecret
              ? el("button", {
                  class: "hk-btn hk-btn-secondary hk-btn-sm",
                  type: "button",
                  text: "Rotate Secret",
                  onclick: async () => {
                    try {
                      const r = await api(`/admin/organizations/${orgId}/clients/${seg(c.clientId)}/rotate-secret`, {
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
              class: "hk-btn hk-btn-danger hk-btn-sm",
              type: "button",
              text: "Delete",
              onclick: async () => {
                if (!confirm(`Delete OAuth client ${c.clientId}?`)) return;
                try {
                  await api(`/admin/organizations/${orgId}/clients/${seg(c.clientId)}`, { method: "DELETE" });
                  toast("Client deleted");
                  loadClientsAndResources();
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
    } else {
      renderErrorIn("clients-table", clients.error);
    }

    if (resources.ok) {
      renderTable(
        "resources-table",
        ["Resource URI", "Name", "Created", "Actions"],
        resources.value.map((r) => [
          el("code", { text: r.resource }),
          r.name,
          fmtDate(r.createdAt),
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "Unregister",
            onclick: async () => {
              try {
                await api(`/organizations/current/resources?resource=${encodeURIComponent(r.resource)}`, {
                  method: "DELETE",
                });
                toast("Resource unregistered");
                loadClientsAndResources();
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ]),
        "No protected resources registered."
      );
    } else {
      renderErrorIn("resources-table", resources.error);
    }
  }

  // ── Groups & Roles, Client Scopes, Identity Providers & SAML ───────────

  function flattenGroups(list) {
    return (list || []).flatMap((g) => [g, ...flattenGroups(g.subGroups || [])]);
  }

  async function openGroupInspector(group) {
    const orgId = seg(state.me.organization.organizationId);
    const gid = seg(group.id);
    const [membersRes, rolesRes, allRolesRes] = await Promise.all([
      settled(api(`/admin/realms/${orgId}/groups/${gid}/members`)),
      settled(api(`/admin/realms/${orgId}/groups/${gid}/role-mappings/realm`)),
      settled(api(`/admin/realms/${orgId}/roles`)),
    ]);
    state.selectedGroup = { group, allRoles: allRolesRes.ok ? allRolesRes.value : [] };
    $("group-inspector").hidden = false;
    $("group-inspector-title").textContent = group.name;
    $("group-inspector-subtitle").textContent = group.path || `/${group.name}`;

    if (membersRes.ok) {
      renderTable(
        "group-members-table",
        ["Username", "Email", "Actions"],
        membersRes.value.map((u) => [
          el("code", { text: u.username || "—" }),
          u.email || "—",
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "Remove",
            onclick: async () => {
              try {
                await api(`/admin/realms/${orgId}/users/${seg(u.id)}/groups/${gid}`, { method: "DELETE" });
                toast("Removed from group");
                openGroupInspector(group);
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ]),
        "No members in this group."
      );
    } else {
      renderErrorIn("group-members-table", membersRes.error);
    }

    const roleSel = $("group-add-role-select");
    roleSel.textContent = "";
    roleSel.appendChild(el("option", { value: "", text: "— select role —" }));
    if (allRolesRes.ok) {
      allRolesRes.value.forEach((r) => roleSel.appendChild(el("option", { value: r.name, text: r.name })));
    }
    if (rolesRes.ok) {
      renderTable(
        "group-roles-table",
        ["Role", "Actions"],
        rolesRes.value.map((r) => [
          badge(r.name, "ok"),
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "Remove",
            onclick: async () => {
              try {
                await api(`/admin/realms/${orgId}/groups/${gid}/role-mappings/realm`, {
                  method: "DELETE",
                  body: [{ id: r.id, name: r.name }],
                });
                toast("Role removed from group");
                openGroupInspector(group);
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ]),
        "No realm roles assigned to this group."
      );
    } else {
      renderErrorIn("group-roles-table", rolesRes.error);
    }
  }

  async function loadGroupsAndRoles() {
    const orgId = seg(state.me.organization.organizationId);
    const [groupsRes, rolesRes] = await Promise.all([
      settled(api(`/admin/realms/${orgId}/groups`)),
      settled(api(`/admin/realms/${orgId}/roles`)),
    ]);

    const parentSel = $("group-parent");
    parentSel.textContent = "";
    parentSel.appendChild(el("option", { value: "", text: "Root group" }));
    if (groupsRes.ok) {
      const flat = flattenGroups(groupsRes.value);
      flat.forEach((g) => parentSel.appendChild(el("option", { value: g.id, text: g.path || g.name })));
      renderTable(
        "groups-table",
        ["Path", "Subgroups", "Actions"],
        flat.map((g) => [
          el("code", { text: g.path || `/${g.name}` }),
          String(g.subGroupCount || 0),
          el("div", { class: "hk-btn-row" }, [
            el("button", {
              class: "hk-btn hk-btn-secondary hk-btn-sm",
              type: "button",
              text: "Members",
              onclick: () => openGroupInspector(g),
            }),
            el("button", {
              class: "hk-btn hk-btn-danger hk-btn-sm",
              type: "button",
              text: "Delete",
              onclick: async () => {
                if (!confirm(`Delete group ${g.path || g.name}?`)) return;
                try {
                  await api(`/admin/realms/${orgId}/groups/${seg(g.id)}`, { method: "DELETE" });
                  if (state.selectedGroup && state.selectedGroup.group.id === g.id) {
                    state.selectedGroup = null;
                    $("group-inspector").hidden = true;
                  }
                  toast("Group deleted");
                  loadGroupsAndRoles();
                } catch (e) {
                  toast(e.message, true);
                }
              },
            }),
          ]),
        ]),
        "No groups defined yet."
      );
    } else {
      renderErrorIn("groups-table", groupsRes.error);
    }

    if (rolesRes.ok) {
      renderTable(
        "realm-roles-table",
        ["Role", "Description", "Actions"],
        rolesRes.value.map((r) => [
          badge(r.name, "ok"),
          r.description || "—",
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "Delete",
            onclick: async () => {
              if (!confirm(`Delete role ${r.name}?`)) return;
              try {
                await api(`/admin/realms/${orgId}/roles/${seg(r.name)}`, { method: "DELETE" });
                toast("Realm role deleted");
                loadGroupsAndRoles();
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ]),
        "No realm roles defined yet."
      );
    } else {
      renderErrorIn("realm-roles-table", rolesRes.error);
    }
  }

  async function loadClientScopes() {
    const orgId = seg(state.me.organization.organizationId);
    const [scopesRes, defRes, optRes] = await Promise.all([
      settled(api(`/admin/realms/${orgId}/client-scopes`)),
      settled(api(`/admin/realms/${orgId}/default-default-client-scopes`)),
      settled(api(`/admin/realms/${orgId}/default-optional-client-scopes`)),
    ]);
    if (!scopesRes.ok) {
      renderErrorIn("client-scopes-list-table", scopesRes.error);
      return;
    }
    const defaults = new Set((defRes.ok ? defRes.value : []).map((s) => s.id));
    const optionals = new Set((optRes.ok ? optRes.value : []).map((s) => s.id));
    renderTable(
      "client-scopes-list-table",
      ["Scope", "Protocol", "Description", "Realm Assignment", "Actions"],
      scopesRes.value.map((sc) => {
        const current = defaults.has(sc.id) ? "default" : optionals.has(sc.id) ? "optional" : "none";
        const assignSel = el(
          "select",
          { class: "hk-select hk-select-auto" },
          [
            ["none", "Unassigned"],
            ["default", "Default"],
            ["optional", "Optional"],
          ].map(([val, label]) => {
            const opt = el("option", { value: val, text: label });
            if (val === current) opt.selected = true;
            return opt;
          })
        );
        assignSel.addEventListener("change", async () => {
          const next = assignSel.value;
          try {
            if (current === "default") {
              await api(`/admin/realms/${orgId}/default-default-client-scopes/${seg(sc.id)}`, { method: "DELETE" });
            } else if (current === "optional") {
              await api(`/admin/realms/${orgId}/default-optional-client-scopes/${seg(sc.id)}`, { method: "DELETE" });
            }
            if (next === "default") {
              await api(`/admin/realms/${orgId}/default-default-client-scopes/${seg(sc.id)}`, { method: "PUT" });
            } else if (next === "optional") {
              await api(`/admin/realms/${orgId}/default-optional-client-scopes/${seg(sc.id)}`, { method: "PUT" });
            }
            toast("Scope assignment updated");
            loadClientScopes();
          } catch (e) {
            toast(e.message, true);
            loadClientScopes();
          }
        });
        return [
          el("code", { text: sc.name }),
          sc.protocol || "openid-connect",
          sc.description || "—",
          assignSel,
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "Delete",
            onclick: async () => {
              if (!confirm(`Delete client scope ${sc.name}?`)) return;
              try {
                await api(`/admin/realms/${orgId}/client-scopes/${seg(sc.id)}`, { method: "DELETE" });
                toast("Client scope deleted");
                loadClientScopes();
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ];
      }),
      "No client scopes."
    );
  }

  async function loadIdentityProviders() {
    const orgId = seg(state.me.organization.organizationId);
    const [idpsRes, samlIdpsRes, samlSpsRes] = await Promise.all([
      settled(api(`/admin/realms/${orgId}/identity-provider/instances`)),
      settled(api("/organizations/current/saml/providers")),
      settled(api("/organizations/current/saml/clients")),
    ]);

    if (idpsRes.ok) {
      renderTable(
        "idps-table",
        ["Alias", "Provider", "Display Name", "Client ID", "Status", "Actions"],
        idpsRes.value.map((p) => [
          el("code", { text: p.alias }),
          badge(p.providerId || "oidc", "gold"),
          p.displayName || p.alias,
          el("code", { text: (p.config && p.config.clientId) || "—" }),
          badge(p.enabled ? "enabled" : "disabled", p.enabled ? "ok" : "danger"),
          el("div", { class: "hk-btn-row" }, [
            el("button", {
              class: "hk-btn hk-btn-secondary hk-btn-sm",
              type: "button",
              text: p.enabled ? "Disable" : "Enable",
              onclick: async () => {
                try {
                  await api(`/admin/realms/${orgId}/identity-provider/instances/${seg(p.alias)}`, {
                    method: "PUT",
                    body: Object.assign({}, p, { enabled: !p.enabled }),
                  });
                  toast(`Provider ${p.alias} ${!p.enabled ? "enabled" : "disabled"}`);
                  loadIdentityProviders();
                } catch (e) {
                  toast(e.message, true);
                }
              },
            }),
            el("button", {
              class: "hk-btn hk-btn-danger hk-btn-sm",
              type: "button",
              text: "Delete",
              onclick: async () => {
                if (!confirm(`Delete identity provider ${p.alias}?`)) return;
                try {
                  await api(`/admin/realms/${orgId}/identity-provider/instances/${seg(p.alias)}`, { method: "DELETE" });
                  toast("Identity provider deleted");
                  loadIdentityProviders();
                } catch (e) {
                  toast(e.message, true);
                }
              },
            }),
          ]),
        ]),
        "No OIDC or social identity providers configured."
      );
    } else {
      renderErrorIn("idps-table", idpsRes.error);
    }

    if (samlIdpsRes.ok) {
      renderTable(
        "saml-idps-table",
        ["Alias", "Display Name", "Entity ID", "SSO URL", "Status", "Actions"],
        samlIdpsRes.value.map((p) => [
          el("code", { text: p.alias }),
          p.displayName,
          el("code", { text: p.entityId }),
          el("code", { text: p.ssoUrl }),
          badge(p.enabled ? "enabled" : "disabled", p.enabled ? "ok" : "danger"),
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "Delete",
            onclick: async () => {
              if (!confirm(`Delete SAML provider ${p.alias}?`)) return;
              try {
                await api(`/organizations/current/saml/providers/${seg(p.id)}`, { method: "DELETE" });
                toast("SAML provider deleted");
                loadIdentityProviders();
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ]),
        "No upstream SAML 2.0 providers configured."
      );
    } else {
      renderErrorIn("saml-idps-table", samlIdpsRes.error);
    }

    if (samlSpsRes.ok) {
      renderTable(
        "saml-sps-table",
        ["Entity ID", "ACS URL", "Signing", "Status", "Actions"],
        samlSpsRes.value.map((sp) => [
          el("code", { text: sp.entityId }),
          el("code", { text: sp.acsUrl }),
          badge(
            [sp.signResponse && "Resp", sp.signAssertion && "Assert"].filter(Boolean).join("+") || "None",
            "gold"
          ),
          badge(sp.enabled ? "enabled" : "disabled", sp.enabled ? "ok" : "danger"),
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "Delete",
            onclick: async () => {
              if (!confirm(`Delete SAML SP client ${sp.entityId}?`)) return;
              try {
                await api(`/organizations/current/saml/clients/${seg(sp.id)}`, { method: "DELETE" });
                toast("SAML SP client deleted");
                loadIdentityProviders();
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ]),
        "No downstream SAML 2.0 SP clients registered."
      );
    } else {
      renderErrorIn("saml-sps-table", samlSpsRes.error);
    }
  }

  async function loadSecurityAudit() {
    const orgId = seg(state.me.organization.organizationId);
    const [keys, sessions, audit] = await Promise.all([
      settled(api("/auth/signing-keys")),
      settled(api(`/admin/organizations/${orgId}/sessions`)),
      settled(api("/organizations/current/audit-events?limit=60")),
    ]);

    if (keys.ok) {
      $("audit-rotate-keys-btn").hidden = false;
      renderTable(
        "audit-signing-keys-list",
        ["KID", "Alg", "State", "Activated"],
        keys.value.map((k) => [
          el("code", { text: k.kid }),
          (k.alg || "").startsWith("ML-DSA")
            ? el("span", { class: "hk-btn-row" }, [k.alg, badge("PQC", "ok")])
            : k.alg,
          badge(k.state, k.state === "active" ? "ok" : "gold"),
          k.activatedAt ? fmtDate(k.activatedAt) : `from ${fmtDate(k.activateAfter)}`,
        ]),
        "No signing keys minted yet. Click Rotate Keys or issue a token to initialize the key set."
      );
    } else {
      $("audit-rotate-keys-btn").hidden = [403, 404, 501].includes(keys.error.status);
      renderErrorIn("audit-signing-keys-list", keys.error);
    }

    if (sessions.ok) {
      renderTable(
        "sessions-table",
        ["Session", "IP", "Last Seen", "Actions"],
        sessions.value.map((s) => [
          el("code", { text: (s.sessionRef || "").slice(0, 14) }),
          s.ipAddress || "—",
          fmtDate(s.lastSeenAt || s.createdAt),
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "End",
            onclick: async () => {
              try {
                await api(`/admin/organizations/${orgId}/sessions/${seg(s.sessionRef)}`, { method: "DELETE" });
                toast("Session revoked");
                loadSecurityAudit();
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ]),
        "No active sessions visible."
      );
    } else {
      renderErrorIn("sessions-table", sessions.error);
    }

    if (audit.ok) {
      state.auditEvents = (audit.value && audit.value.events) || [];
      renderAuditTable();
    } else {
      state.auditEvents = [];
      renderErrorIn("audit-table", audit.error);
    }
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

  async function loadAgents() {
    const res = await settled(api("/organizations/current/agents"));
    if (!res.ok) {
      renderErrorIn("agents-table", res.error);
      return;
    }
    renderTable(
      "agents-table",
      ["Name", "Client ID", "Scopes", "DPoP", "Status", "Actions"],
      res.value.map((a) => [
        a.name,
        el("code", { text: a.clientId }),
        (a.scopes || []).join(", ") || "—",
        a.dpopBoundAccessTokens ? badge("DPoP", "ok") : badge("Bearer"),
        badge(a.status, a.status === "active" ? "ok" : "danger"),
        a.status === "active"
          ? el("button", {
              class: "hk-btn hk-btn-danger hk-btn-sm",
              type: "button",
              text: "Kill Switch",
              onclick: async () => {
                if (!confirm(`Disable agent ${a.name}? All its tokens will stop working.`)) return;
                try {
                  await api(`/organizations/current/agents/${seg(a.agentId)}/disable`, {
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
  }

  async function loadIntegrations() {
    const orgId = seg(state.me.organization.organizationId);
    const [apikeys, scim, ssfStreams, ssfKeys] = await Promise.all([
      settled(api("/organizations/current/api-keys")),
      settled(api(`/admin/organizations/${orgId}/scim-tokens`)),
      settled(api(`/admin/organizations/${orgId}/ssf/streams`)),
      settled(api("/admin/ssf/signing-keys")),
    ]);

    if (apikeys.ok) {
      renderTable(
        "apikeys-table",
        ["Name", "Scopes", "Status", "Created", "Actions"],
        apikeys.value.map((k) => [
          k.name,
          (k.scopes || []).join(", ") || "—",
          k.revokedAt ? badge("revoked", "danger") : badge("active", "ok"),
          fmtDate(k.createdAt),
          k.revokedAt
            ? "—"
            : el("button", {
                class: "hk-btn hk-btn-danger hk-btn-sm",
                type: "button",
                text: "Revoke",
                onclick: async () => {
                  try {
                    await api(`/organizations/current/api-keys/${seg(k.keyId)}`, { method: "DELETE" });
                    toast("API key revoked");
                    loadIntegrations();
                  } catch (e) {
                    toast(e.message, true);
                  }
                },
              }),
        ]),
        "No API keys yet."
      );
    } else {
      renderErrorIn("apikeys-table", apikeys.error);
    }

    if (scim.ok) {
      renderTable(
        "scim-table",
        ["Name", "SCIM Base URL", "Status", "Created", "Actions"],
        scim.value.map((tk) => [
          tk.name,
          el("code", { text: tk.scimBaseUrl }),
          tk.revokedAt ? badge("revoked", "danger") : badge("active", "ok"),
          fmtDate(tk.createdAt),
          tk.revokedAt
            ? "—"
            : el("button", {
                class: "hk-btn hk-btn-danger hk-btn-sm",
                type: "button",
                text: "Revoke",
                onclick: async () => {
                  try {
                    await api(`/admin/organizations/${orgId}/scim-tokens/${seg(tk.tokenId)}`, { method: "DELETE" });
                    toast("SCIM token revoked");
                    loadIntegrations();
                  } catch (e) {
                    toast(e.message, true);
                  }
                },
              }),
        ]),
        "No SCIM tokens minted."
      );
    } else {
      renderErrorIn("scim-table", scim.error);
    }

    if (ssfStreams.ok) {
      renderTable(
        "ssf-streams-table",
        ["Stream ID", "Method", "Status", "Events", "Actions"],
        ssfStreams.value.map((s) => {
          const nextStatus = s.status === "enabled" ? "paused" : "enabled";
          return [
            el("code", { text: s.streamId }),
            s.deliveryMethod,
            badge(s.status, s.status === "enabled" ? "ok" : s.status === "paused" ? "gold" : "danger"),
            String((s.eventsDelivered || []).length),
            el("div", { class: "hk-btn-row" }, [
              el("button", {
                class: "hk-btn hk-btn-secondary hk-btn-sm",
                type: "button",
                text: nextStatus === "paused" ? "Pause" : "Enable",
                onclick: async () => {
                  try {
                    await api(`/admin/organizations/${orgId}/ssf/streams/${seg(s.streamId)}/status`, {
                      method: "POST",
                      body: { status: nextStatus, reason: "Updated from Console" },
                    });
                    toast(`SSF stream ${nextStatus}`);
                    loadIntegrations();
                  } catch (e) {
                    toast(e.message, true);
                  }
                },
              }),
            ]),
          ];
        }),
        "No Shared Signals streams configured."
      );
    } else {
      renderErrorIn("ssf-streams-table", ssfStreams.error);
    }

    if (ssfKeys.ok) {
      $("ssf-rotate-key-btn").hidden = false;
      renderTable(
        "ssf-keys-table",
        ["SET Key ID", "State", "Created"],
        ssfKeys.value.map((k) => [
          el("code", { text: k.kid }),
          badge(k.state, k.state === "active" ? "ok" : "gold"),
          fmtDate(k.createdAt),
        ]),
        "No SET signing keys yet."
      );
    } else {
      $("ssf-rotate-key-btn").hidden = [403, 404, 501].includes(ssfKeys.error.status);
      renderErrorIn("ssf-keys-table", ssfKeys.error);
    }
  }

  // ── Hosted UI Studio (Full API coverage) ───────────────────────────────

  function currentUiScope() {
    return $("theme-scope").value === "global" ? "global" : state.me.organization.organizationId;
  }

  function populateAssetSelect(selectId, assets, selectedId, allowedKinds) {
    const sel = $(selectId);
    sel.textContent = "";
    sel.appendChild(el("option", { value: "", text: "— none —" }));
    (assets || [])
      .filter((a) => !allowedKinds || allowedKinds.includes(a.kind))
      .forEach((a) => {
        const opt = el("option", { value: a.assetId, text: `${a.kind} · ${a.contentType} (${a.assetId.slice(0, 8)})` });
        if (selectedId && a.assetId === selectedId) opt.selected = true;
        sel.appendChild(opt);
      });
  }

  function renderFooterLinksList() {
    const wrap = $("theme-footer-links-list");
    wrap.textContent = "";
    if (!state.footerLinks.length) {
      wrap.appendChild(el("p", { class: "hk-muted", text: "No footer links configured." }));
      return;
    }
    state.footerLinks.forEach((link, idx) => {
      wrap.appendChild(
        el("div", { class: "hk-btn-row" }, [
          el("strong", { text: link.label }),
          el("code", { text: link.url }),
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "Remove",
            onclick: () => {
              state.footerLinks.splice(idx, 1);
              renderFooterLinksList();
            },
          }),
        ])
      );
    });
  }

  function isSafeSameOriginPath(url) {
    return typeof url === "string" && url.startsWith("/") && !url.startsWith("//");
  }

  function renderAssetsTable(assets) {
    const scope = seg(currentUiScope());
    renderTable(
      "assets-table",
      ["Preview", "Kind", "Type", "Size", "Actions"],
      (assets || []).map((a) => [
        (a.contentType || "").startsWith("image/") && isSafeSameOriginPath(a.url)
          ? el("img", { class: "hk-asset-thumb", src: a.url, alt: a.kind })
          : badge(a.kind === "font" ? "FONT" : "ASSET"),
        badge(a.kind, "gold"),
        el("code", { text: a.contentType }),
        `${Math.max(1, Math.round((a.size || 0) / 1024))} KiB`,
        el("div", { class: "hk-btn-row" }, [
          el("button", {
            class: "hk-btn hk-btn-secondary hk-btn-sm",
            type: "button",
            text: "Copy URL",
            onclick: async () => {
              try {
                await navigator.clipboard.writeText(a.url);
                toast("Asset URL copied");
              } catch (_) {
                toast("Clipboard unavailable", true);
              }
            },
          }),
          el("button", {
            class: "hk-btn hk-btn-danger hk-btn-sm",
            type: "button",
            text: "Delete",
            onclick: async () => {
              try {
                await api(`/admin/ui/${scope}/assets/${seg(a.assetId)}`, { method: "DELETE" });
                toast("Asset deleted");
                loadThemeStudio();
              } catch (e) {
                toast(e.message, true);
              }
            },
          }),
        ]),
      ]),
      "No uploaded assets in this scope."
    );
  }

  async function loadThemeStudio() {
    const scope = seg(currentUiScope());
    state.uiOverview = null;
    const themeSaveBtn = document.querySelector("#theme-form button[type='submit']");
    if (themeSaveBtn) themeSaveBtn.disabled = true;
    try {
      const ui = await api(`/admin/ui/${scope}`);
      state.uiOverview = ui;
      if (themeSaveBtn) themeSaveBtn.disabled = false;
      const th = (ui && ui.theme) || {};
      $("theme-display-name").value = th.displayName || "";
      $("theme-layout").value = th.layout || "centered";
      $("theme-font").value = th.font || "system";
      $("theme-radius").value = th.borderRadius !== undefined && th.borderRadius !== null ? th.borderRadius : "";
      $("theme-social-proof").value = th.socialProof || "";

      const setPalette = (prefix, palette) => {
        const obj = palette || {};
        COLOR_FIELDS.forEach((field) => {
          const val = obj[field] || "";
          $(`${prefix}-${field}`).value = val;
          syncColorFieldState(prefix, field);
        });
      };
      setPalette("color-light", th.colors);
      setPalette("color-dark", th.darkColors);

      const imageKinds = ["logo", "logo_dark", "favicon", "background", "image"];
      populateAssetSelect("theme-logo-asset", ui.assets, th.logoAssetId, imageKinds);
      populateAssetSelect("theme-logo-dark-asset", ui.assets, th.logoDarkAssetId, imageKinds);
      populateAssetSelect("theme-favicon-asset", ui.assets, th.faviconAssetId, imageKinds);
      populateAssetSelect("theme-bg-asset", ui.assets, th.backgroundAssetId, imageKinds);
      populateAssetSelect("theme-font-asset", ui.assets, th.fontAssetId, ["font"]);

      state.footerLinks = Array.isArray(th.footerLinks) ? th.footerLinks.map((l) => ({ label: l.label, url: l.url })) : [];
      renderFooterLinksList();
      renderAssetsTable(ui.assets || []);

      const tplSel = $("template-select");
      const prevTpl = tplSel.value;
      tplSel.textContent = "";
      (ui.overridableTemplates || []).forEach((name) => {
        const active = (ui.templates || []).find((row) => row.name === name);
        const opt = el("option", { value: name, text: active ? `${name} (v${active.version})` : `${name} (built-in)` });
        if (name === prevTpl) opt.selected = true;
        tplSel.appendChild(opt);
      });

      if (state.studioTab === "css") await loadStudioCss();
      if (state.studioTab === "templates") await loadStudioTemplateList();
      if (state.studioTab === "i18n") renderI18nOverrides();
    } catch (e) {
      showSectionNotice("Hosted UI Studio unavailable", e.message);
    }
    await refreshPreview();
  }

  function buildMergedThemePayload() {
    // Merge over the existing theme document so fields managed in other sub-tabs
    // (such as `text` overrides) are never silently wiped on save.
    const base = state.uiOverview && state.uiOverview.theme
      ? JSON.parse(JSON.stringify(state.uiOverview.theme))
      : {};
    const optStr = (id) => {
      const v = $(id).value.trim();
      return v ? v : undefined;
    };
    const readPalette = (prefix) => {
      const out = {};
      COLOR_FIELDS.forEach((field) => {
        const v = $(`${prefix}-${field}`).value.trim();
        if (v) out[field] = v;
      });
      return out;
    };
    const next = Object.assign({}, base, {
      displayName: optStr("theme-display-name"),
      layout: $("theme-layout").value || undefined,
      font: $("theme-font").value || undefined,
      borderRadius: $("theme-radius").value !== "" ? Number($("theme-radius").value) : undefined,
      socialProof: optStr("theme-social-proof"),
      colors: readPalette("color-light"),
      darkColors: readPalette("color-dark"),
      logoAssetId: optStr("theme-logo-asset"),
      logoDarkAssetId: optStr("theme-logo-dark-asset"),
      faviconAssetId: optStr("theme-favicon-asset"),
      backgroundAssetId: optStr("theme-bg-asset"),
      fontAssetId: optStr("theme-font-asset"),
      footerLinks: state.footerLinks.length ? state.footerLinks : undefined,
    });
    Object.keys(next).forEach((k) => {
      if (next[k] === undefined) delete next[k];
    });
    return next;
  }

  async function loadStudioCss() {
    const scope = seg(currentUiScope());
    $("css-error").hidden = true;
    const [cssRes, versionsRes] = await Promise.all([
      settled(api(`/admin/ui/${scope}/css`, { headers: { Accept: "text/css" }, rawText: true })),
      settled(api(`/admin/ui/${scope}/css/versions`)),
    ]);
    if (cssRes.ok) {
      $("css-editor").value = cssRes.value || "";
    } else {
      $("css-error").textContent = cssRes.error.message;
      $("css-error").hidden = false;
    }
    if (versionsRes.ok) {
      renderTable(
        "css-versions-table",
        ["Version", "State", "Created", "Actions"],
        versionsRes.value.map((v) => [
          `v${v.version}`,
          v.active ? badge("active", "ok") : badge("archived"),
          fmtDate(v.createdAt),
          v.active
            ? "—"
            : el("button", {
                class: "hk-btn hk-btn-secondary hk-btn-sm",
                type: "button",
                text: "Restore",
                onclick: async () => {
                  try {
                    await api(`/admin/ui/${scope}/css/versions/${seg(v.version)}/restore`, { method: "POST" });
                    toast(`CSS v${v.version} restored`);
                    await loadStudioCss();
                    await refreshPreview();
                  } catch (e) {
                    toast(e.message, true);
                  }
                },
              }),
        ]),
        "No CSS versions saved yet."
      );
    } else {
      renderErrorIn("css-versions-table", versionsRes.error);
    }
  }

  async function loadStudioTemplateList() {
    const scope = seg(currentUiScope());
    const name = $("template-select").value;
    if (!name) return;
    $("template-problems").hidden = true;
    const [srcRes, verRes] = await Promise.all([
      settled(api(`/admin/ui/${scope}/templates/${seg(name)}`, { headers: { Accept: "text/plain" }, rawText: true })),
      settled(api(`/admin/ui/${scope}/templates/${seg(name)}/versions`)),
    ]);
    if (srcRes.ok) {
      $("template-editor").value = srcRes.value || "";
    } else {
      $("template-problems").textContent = srcRes.error.message;
      $("template-problems").hidden = false;
    }
    if (verRes.ok) {
      renderTable(
        "template-versions-table",
        ["Version", "State", "Created", "Actions"],
        verRes.value.map((v) => [
          `v${v.version}`,
          v.active ? badge("active", "ok") : badge("archived"),
          fmtDate(v.createdAt),
          v.active
            ? "—"
            : el("button", {
                class: "hk-btn hk-btn-secondary hk-btn-sm",
                type: "button",
                text: "Restore",
                onclick: async () => {
                  try {
                    await api(`/admin/ui/${scope}/templates/${seg(name)}/versions/${seg(v.version)}/restore`, { method: "POST" });
                    toast(`${name} v${v.version} restored`);
                    await loadStudioTemplateList();
                    await refreshPreview();
                  } catch (e) {
                    toast(e.message, true);
                  }
                },
              }),
        ]),
        "Using built-in template (no override versions)."
      );
    } else {
      renderErrorIn("template-versions-table", verRes.error);
    }
  }

  function renderI18nOverrides() {
    const locale = $("i18n-locale-select").value || "en";
    const textMap = (state.uiOverview && state.uiOverview.theme && state.uiOverview.theme.text && state.uiOverview.theme.text[locale]) || {};
    const entries = Object.entries(textMap);
    renderTable(
      "i18n-overrides-table",
      ["Key", "Override", "Actions"],
      entries.map(([k, v]) => [
        el("code", { text: k }),
        v,
        el("button", {
          class: "hk-btn hk-btn-danger hk-btn-sm",
          type: "button",
          text: "Remove",
          onclick: async () => {
            const payload = buildMergedThemePayload();
            if (payload.text && payload.text[locale]) {
              delete payload.text[locale][k];
              if (!Object.keys(payload.text[locale]).length) delete payload.text[locale];
            }
            try {
              const updated = await api(`/admin/ui/${seg(currentUiScope())}/theme`, { method: "PUT", body: payload });
              if (state.uiOverview) state.uiOverview.theme = updated;
              toast("Text override removed");
              renderI18nOverrides();
              await refreshPreview();
            } catch (e) {
              toast(e.message, true);
            }
          },
        }),
      ]),
      `No text overrides for ${locale}.`
    );
  }

  async function refreshPreview() {
    const scope = seg(currentUiScope());
    const page = seg($("preview-page").value || "login");
    $("preview-error").hidden = true;
    try {
      const html = await api(`/admin/ui/${scope}/preview/${page}`, {
        headers: { Accept: "text/html" },
        rawText: true,
      });
      $("preview-frame").srcdoc = html;
    } catch (e) {
      $("preview-frame").srcdoc = "";
      $("preview-error").textContent = e.message;
      $("preview-error").hidden = false;
    }
  }

  // ── Event wiring ───────────────────────────────────────────────────────

  window.addEventListener("pagehide", () => {
    clearSecrets();
    clearSensitiveInputs();
  });

  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("auth-error").hidden = true;
    const btn = $("console-login-submit");
    if (btn) btn.disabled = true;
    try {
      const res = await api("/auth/login", {
        method: "POST",
        body: { email: $("login-email").value.trim(), password: $("login-password").value },
        skipAuthRedirect: true,
      });
      if (res && res.mfaRequired && res.challengeToken) {
        state.mfaChallenge = res.challengeToken;
        $("login-password").value = "";
        $("login-form").hidden = true;
        $("mfa-form").hidden = false;
        $("mfa-code").focus();
        return;
      }
      enterApp(res);
    } catch (err) {
      $("login-password").value = "";
      $("auth-error").textContent = err.message;
      $("auth-error").hidden = false;
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  $("passkey-login-btn").addEventListener("click", async () => {
    $("auth-error").hidden = true;
    if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.get) {
      $("auth-error").textContent = t("auth.passkey_unsupported");
      $("auth-error").hidden = false;
      return;
    }
    try {
      const email = $("login-email").value.trim();
      const start = await api("/auth/passkeys/login/start", {
        method: "POST",
        body: email ? { email } : {},
        skipAuthRedirect: true,
      });
      const publicKey = Object.assign({}, start.options, {
        challenge: b64uToBytes(start.options.challenge),
      });
      if (Array.isArray(publicKey.allowCredentials)) {
        publicKey.allowCredentials = publicKey.allowCredentials.map((c) =>
          Object.assign({}, c, { id: typeof c.id === "string" ? b64uToBytes(c.id) : c.id })
        );
      }
      const cred = await navigator.credentials.get({ publicKey });
      if (!cred || !cred.response) throw new Error("Passkey assertion cancelled");
      const finished = await api("/auth/passkeys/login/finish", {
        method: "POST",
        body: {
          challengeId: start.challengeId,
          id: bytesToB64u(cred.rawId),
          clientDataJson: bytesToB64u(cred.response.clientDataJSON),
          authenticatorData: bytesToB64u(cred.response.authenticatorData),
          signature: bytesToB64u(cred.response.signature),
          userHandle: cred.response.userHandle ? bytesToB64u(cred.response.userHandle) : null,
        },
        skipAuthRedirect: true,
      });
      if (finished && finished.mfaRequired && finished.challengeToken) {
        state.mfaChallenge = finished.challengeToken;
        $("login-form").hidden = true;
        $("mfa-form").hidden = false;
        $("mfa-code").focus();
        return;
      }
      enterApp(finished);
    } catch (err) {
      $("auth-error").textContent = err.message || "Passkey sign-in failed";
      $("auth-error").hidden = false;
    }
  });

  $("mfa-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("auth-error").hidden = true;
    const btn = $("console-mfa-submit");
    if (btn) btn.disabled = true;
    try {
      const res = await api("/auth/mfa/verify", {
        method: "POST",
        body: { challengeToken: state.mfaChallenge, code: $("mfa-code").value.trim() },
        skipAuthRedirect: true,
      });
      enterApp(res);
    } catch (err) {
      $("auth-error").textContent = err.message;
      $("auth-error").hidden = false;
    } finally {
      $("mfa-code").value = "";
      if (btn) btn.disabled = false;
    }
  });

  $("logout-btn").addEventListener("click", async () => {
    clearSecrets();
    await api("/auth/logout", { method: "POST", skipAuthRedirect: true }).catch(() => null);
    showAuth();
  });

  $("org-select").addEventListener("change", async () => {
    clearSecrets();
    const previousOrgId = state.me && state.me.organization ? state.me.organization.organizationId : "";
    const targetOrgId = $("org-select").value;
    try {
      const me = await api("/auth/switch-organization", {
        method: "POST",
        body: { organizationId: targetOrgId },
        skipAuthRedirect: true,
      });
      enterApp(me);
      toast(`Switched to ${me.organization.name}`);
    } catch (e) {
      const isSignInAgain = e.status === 401 || (e.status === 403 && e.payload && e.payload.code === "sign_in_again");
      if (isSignInAgain) {
        state.pendingRoute = { section: state.tab, realm: targetOrgId, reauthTried: false };
        showAuth(t("auth.reauth_required"));
        return;
      }
      if (previousOrgId) $("org-select").value = previousOrgId;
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

  document.querySelectorAll(".hk-nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab, true));
  });

  document.querySelectorAll(".hk-subnav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab, true));
  });

  window.addEventListener("keydown", (e) => {
    if (!state.me) return;
    if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "r") {
      e.preventDefault();
      loadActiveTab();
    }
  });

  $("audit-rotate-keys-btn").addEventListener("click", async () => {
    try {
      await api("/auth/signing-keys/rotate", { method: "POST", body: {} });
      toast("Signing keys rotated");
      loadSecurityAudit();
    } catch (e) {
      toast(e.message, true);
    }
  });

  $("logout-all-sessions-btn").addEventListener("click", async () => {
    if (!confirm("Sign out all active sessions in this organization?")) return;
    const orgId = seg(state.me.organization.organizationId);
    try {
      await api(`/admin/realms/${orgId}/logout-all`, { method: "POST" });
      toast("All realm sessions signed out");
      loadSecurityAudit();
    } catch (e) {
      toast(e.message, true);
    }
  });

  document.querySelectorAll(".hk-subtab").forEach((btn) => {
    if (btn.dataset.studioTab) {
      btn.addEventListener("click", () => switchStudioTab(btn.dataset.studioTab));
    } else if (btn.dataset.userTab) {
      btn.addEventListener("click", () => switchUserTab(btn.dataset.userTab));
    } else if (btn.dataset.clientTab) {
      btn.addEventListener("click", () => switchClientTab(btn.dataset.clientTab));
    }
  });

  window.addEventListener("hashchange", () => {
    if (!state.me) {
      state.pendingRoute = parseDeepLink();
      return;
    }
    const target = parseDeepLink();
    if (target) {
      state.pendingRoute = target;
      applyPendingRoute(state.me);
    }
  });

  $("refresh-btn").addEventListener("click", loadActiveTab);
  $("lang-toggle").addEventListener("click", toggleLang);
  $("auth-lang-toggle").addEventListener("click", toggleLang);
  $("theme-toggle").addEventListener("click", cycleTheme);
  $("auth-theme-toggle").addEventListener("click", cycleTheme);
  $("secret-banner-close").addEventListener("click", clearSecrets);
  $("without-effect-close").addEventListener("click", () => { $("without-effect-banner").hidden = true; });
  $("section-error-close").addEventListener("click", () => { $("section-error-banner").hidden = true; });
  $("secret-banner-copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("secret-banner-value").textContent || "");
      toast("Copied to clipboard");
    } catch (_) {
      toast("Clipboard unavailable", true);
    }
  });

  $("unseal-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/admin/unseal", {
        method: "POST",
        body: { passphrase: $("unseal-passphrase").value },
      });
      toast("Server unsealed");
      loadOverview();
    } catch (err) {
      toast(err.message, true);
    } finally {
      $("unseal-passphrase").value = "";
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

  $("org-slug-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/organizations/current/slug", {
        method: "PUT",
        body: { slug: $("org-slug-input").value.trim() },
      });
      toast("Realm slug updated");
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("org-settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const rawJson = $("org-settings-json").value.trim();
      const base = rawJson ? JSON.parse(rawJson) : Object.assign({}, state.orgOverrides);
      const merged = mergeOrgStructuredInto(base);
      const orgId = seg(state.me.organization.organizationId);
      const updated = await api(`/admin/organizations/${orgId}/settings`, { method: "PUT", body: merged });
      state.orgOverrides = updated.overrides || {};
      $("org-settings-version").textContent = `v${updated.version}`;
      $("org-settings-json").value = JSON.stringify(state.orgOverrides, null, 2);
      populateOrgStructured(state.orgOverrides, false);
      toast("Organization overrides saved");
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("org-settings-reset").addEventListener("click", async () => {
    if (!confirm("Remove all organization overrides?")) return;
    try {
      const orgId = seg(state.me.organization.organizationId);
      await api(`/admin/organizations/${orgId}/settings`, { method: "DELETE" });
      toast("Organization overrides removed");
      loadRealmsAndSettings();
    } catch (err) {
      toast(err.message, true);
    }
  });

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

  // Users directory & Help-Desk Inspector wiring
  $("users-search-btn").addEventListener("click", loadUsers);
  $("users-search").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      loadUsers();
    }
  });
  $("user-inspector-close").addEventListener("click", () => {
    state.selectedUser = null;
    $("user-reset-password-val").value = "";
    $("user-inspector").hidden = true;
  });

  $("create-user-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgId = seg(state.me.organization.organizationId);
    const body = {
      username: $("new-user-username").value.trim(),
      email: $("new-user-email").value.trim(),
      enabled: $("new-user-enabled").checked,
      emailVerified: $("new-user-verified").checked,
    };
    const first = $("new-user-first").value.trim();
    const last = $("new-user-last").value.trim();
    const pw = $("new-user-password").value;
    if (first) body.firstName = first;
    if (last) body.lastName = last;
    if (pw) body.credentials = [{ type: "password", value: pw }];
    try {
      await api(`/admin/realms/${orgId}/users`, { method: "POST", body });
      $("create-user-form").reset();
      $("new-user-enabled").checked = true;
      toast("User created");
      loadUsers();
    } catch (err) {
      $("new-user-password").value = "";
      toast(err.message, true);
    }
  });

  $("user-edit-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.selectedUser) return;
    const orgId = seg(state.me.organization.organizationId);
    const uid = seg(state.selectedUser.id);
    try {
      await api(`/admin/realms/${orgId}/users/${uid}`, {
        method: "PUT",
        body: {
          username: $("edit-user-username").value.trim(),
          email: $("edit-user-email").value.trim(),
          firstName: $("edit-user-first").value.trim(),
          lastName: $("edit-user-last").value.trim(),
          enabled: $("edit-user-enabled").checked,
          emailVerified: $("edit-user-verified").checked,
        },
      });
      toast("User profile updated");
      await loadUsers();
      await openUserInspector(state.selectedUser.id);
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("user-delete-btn").addEventListener("click", async () => {
    if (!state.selectedUser) return;
    if (!confirm(`Delete user ${state.selectedUser.data.username || state.selectedUser.id}?`)) return;
    const orgId = seg(state.me.organization.organizationId);
    const uid = seg(state.selectedUser.id);
    try {
      await api(`/admin/realms/${orgId}/users/${uid}`, { method: "DELETE" });
      state.selectedUser = null;
      $("user-inspector").hidden = true;
      toast("User deleted");
      loadUsers();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("user-reset-password-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.selectedUser) return;
    const orgId = seg(state.me.organization.organizationId);
    const uid = seg(state.selectedUser.id);
    try {
      await api(`/admin/realms/${orgId}/users/${uid}/reset-password`, {
        method: "PUT",
        body: { type: "password", value: $("user-reset-password-val").value },
      });
      toast("Password updated");
      openUserInspector(state.selectedUser.id);
    } catch (err) {
      toast(err.message, true);
    } finally {
      $("user-reset-password-val").value = "";
    }
  });

  $("user-send-reset-email-btn").addEventListener("click", async () => {
    if (!state.selectedUser) return;
    const orgId = seg(state.me.organization.organizationId);
    const uid = seg(state.selectedUser.id);
    try {
      await api(`/admin/realms/${orgId}/users/${uid}/execute-actions-email`, {
        method: "PUT",
        body: ["UPDATE_PASSWORD"],
      });
      toast("Password reset email queued");
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("user-force-logout-btn").addEventListener("click", async () => {
    if (!state.selectedUser) return;
    const orgId = seg(state.me.organization.organizationId);
    const uid = seg(state.selectedUser.id);
    try {
      await api(`/admin/realms/${orgId}/users/${uid}/logout`, { method: "POST" });
      toast("User sessions revoked");
      openUserInspector(state.selectedUser.id);
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("user-add-group-btn").addEventListener("click", async () => {
    if (!state.selectedUser) return;
    const gid = $("user-add-group-select").value;
    if (!gid) return;
    const orgId = seg(state.me.organization.organizationId);
    const uid = seg(state.selectedUser.id);
    try {
      await api(`/admin/realms/${orgId}/users/${uid}/groups/${seg(gid)}`, { method: "PUT" });
      toast("Joined group");
      openUserInspector(state.selectedUser.id);
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("user-add-role-btn").addEventListener("click", async () => {
    if (!state.selectedUser) return;
    const name = $("user-add-role-select").value;
    if (!name) return;
    const roleObj = (state.selectedUser.allRoles || []).find((r) => r.name === name);
    if (!roleObj) return;
    const orgId = seg(state.me.organization.organizationId);
    const uid = seg(state.selectedUser.id);
    try {
      await api(`/admin/realms/${orgId}/users/${uid}/role-mappings/realm`, {
        method: "POST",
        body: [{ id: roleObj.id, name: roleObj.name }],
      });
      toast("Role assigned");
      openUserInspector(state.selectedUser.id);
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Client Inspector wiring
  $("client-inspector-close").addEventListener("click", () => {
    state.selectedClient = null;
    $("client-inspector").hidden = true;
  });

  $("client-edit-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.selectedClient) return;
    const orgId = seg(state.me.organization.organizationId);
    const cid = seg(state.selectedClient.clientId);
    const base = Object.assign({}, state.selectedClient.metadata || {});
    const grants = [];
    if ($("edit-grant-auth-code").checked) grants.push("authorization_code");
    if ($("edit-grant-refresh").checked) grants.push("refresh_token");
    if ($("edit-grant-cc").checked) grants.push("client_credentials");
    if ($("edit-grant-device").checked) grants.push("urn:ietf:params:oauth:grant-type:device_code");
    const redirects = splitUriList($("edit-client-redirects").value);
    const postLogout = splitUriList($("edit-client-post-logout").value);
    const metadata = Object.assign({}, base, {
      client_name: $("edit-client-name").value.trim(),
      token_endpoint_auth_method: $("edit-client-auth").value,
      application_type: $("edit-client-app-type").value,
      grant_types: grants,
      scope: $("edit-client-scopes").value.trim(),
    });
    if (redirects.length) {
      metadata.redirect_uris = redirects;
      if (grants.includes("authorization_code")) metadata.response_types = ["code"];
    } else {
      delete metadata.redirect_uris;
      delete metadata.response_types;
    }
    if (postLogout.length) metadata.post_logout_redirect_uris = postLogout;
    else delete metadata.post_logout_redirect_uris;
    const fc = $("edit-client-fc-logout").value.trim();
    const bc = $("edit-client-bc-logout").value.trim();
    if (fc) metadata.frontchannel_logout_uri = fc;
    else delete metadata.frontchannel_logout_uri;
    if (bc) metadata.backchannel_logout_uri = bc;
    else delete metadata.backchannel_logout_uri;

    try {
      const updated = await api(`/admin/organizations/${orgId}/clients/${cid}`, {
        method: "PUT",
        body: metadata,
      });
      if (updated && updated.clientSecret) {
        showSecret(`New secret for ${updated.clientId}`, updated.clientSecret);
      }
      toast("Client metadata updated");
      await loadClientsAndResources();
      await openClientInspector(state.selectedClient.clientId);
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("client-policy-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.selectedClient) return;
    const cid = seg(state.selectedClient.clientId);
    const fapi = $("policy-fapi").value.trim();
    const headless = $("policy-headless-uri").value.trim();
    const webOrigins = splitUriList($("policy-web-origins").value);
    const body = {
      firstParty: $("policy-first-party").checked,
      requirePkce: $("policy-require-pkce").checked,
      allOrganizations: $("policy-all-orgs").checked,
      fapiProfile: fapi || null,
      headlessLoginUri: headless || null,
      webOrigins,
    };
    try {
      await api(`/admin/oauth-clients/${cid}/policy`, { method: "PUT", body });
      toast("Provider policy saved");
      openClientInspector(state.selectedClient.clientId);
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("client-scope-attach-btn").addEventListener("click", async () => {
    if (!state.selectedClient || !state.selectedClient.kcId) return;
    const scopeId = $("client-scope-select").value;
    if (!scopeId) return;
    const kind = $("client-scope-kind").value === "optional" ? "optional-client-scopes" : "default-client-scopes";
    const orgId = seg(state.me.organization.organizationId);
    try {
      await api(`/admin/realms/${orgId}/clients/${seg(state.selectedClient.kcId)}/${kind}/${seg(scopeId)}`, {
        method: "PUT",
      });
      toast("Client scope attached");
      openClientInspector(state.selectedClient.clientId);
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("client-role-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.selectedClient || !state.selectedClient.kcId) return;
    const name = $("client-role-name").value.trim();
    if (!name) return;
    const orgId = seg(state.me.organization.organizationId);
    try {
      await api(`/admin/realms/${orgId}/clients/${seg(state.selectedClient.kcId)}/roles`, {
        method: "POST",
        body: { name },
      });
      $("client-role-name").value = "";
      toast("Client role created");
      openClientInspector(state.selectedClient.clientId);
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Groups & Roles, Client Scopes, Identity Providers & SAML event wiring
  $("group-inspector-close").addEventListener("click", () => {
    state.selectedGroup = null;
    $("group-inspector").hidden = true;
  });

  $("group-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgId = seg(state.me.organization.organizationId);
    const parentId = $("group-parent").value;
    const path = parentId
      ? `/admin/realms/${orgId}/groups/${seg(parentId)}/children`
      : `/admin/realms/${orgId}/groups`;
    try {
      await api(path, { method: "POST", body: { name: $("group-name").value.trim() } });
      $("group-name").value = "";
      toast("Group created");
      loadGroupsAndRoles();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("group-add-role-btn").addEventListener("click", async () => {
    if (!state.selectedGroup) return;
    const name = $("group-add-role-select").value;
    if (!name) return;
    const roleObj = (state.selectedGroup.allRoles || []).find((r) => r.name === name);
    if (!roleObj) return;
    const orgId = seg(state.me.organization.organizationId);
    try {
      await api(`/admin/realms/${orgId}/groups/${seg(state.selectedGroup.group.id)}/role-mappings/realm`, {
        method: "POST",
        body: [{ id: roleObj.id, name: roleObj.name }],
      });
      toast("Role assigned to group");
      openGroupInspector(state.selectedGroup.group);
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("realm-role-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgId = seg(state.me.organization.organizationId);
    const body = { name: $("realm-role-name").value.trim() };
    const desc = $("realm-role-desc").value.trim();
    if (desc) body.description = desc;
    try {
      await api(`/admin/realms/${orgId}/roles`, { method: "POST", body });
      $("realm-role-name").value = "";
      $("realm-role-desc").value = "";
      toast("Realm role created");
      loadGroupsAndRoles();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("scope-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgId = seg(state.me.organization.organizationId);
    const body = { name: $("scope-name").value.trim(), protocol: "openid-connect" };
    const desc = $("scope-desc").value.trim();
    if (desc) body.description = desc;
    try {
      await api(`/admin/realms/${orgId}/client-scopes`, { method: "POST", body });
      $("scope-name").value = "";
      $("scope-desc").value = "";
      toast("Client scope created");
      loadClientScopes();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("idp-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgId = seg(state.me.organization.organizationId);
    const config = {
      clientId: $("idp-client-id").value.trim(),
      jitProvisioning: $("idp-jit").checked ? "true" : "false",
      linkByVerifiedEmail: $("idp-link-email").checked ? "true" : "false",
    };
    const secret = $("idp-client-secret").value;
    if (secret) config.clientSecret = secret;
    const scopes = $("idp-scopes").value.trim();
    if (scopes) config.defaultScope = scopes;
    const issuer = $("idp-issuer").value.trim();
    const authUrl = $("idp-auth-url").value.trim();
    const tokenUrl = $("idp-token-url").value.trim();
    if (issuer) config.issuer = issuer;
    if (authUrl) config.authorizationUrl = authUrl;
    if (tokenUrl) config.tokenUrl = tokenUrl;
    const body = {
      alias: $("idp-alias").value.trim(),
      providerId: $("idp-provider").value,
      displayName: $("idp-display-name").value.trim() || $("idp-alias").value.trim(),
      enabled: true,
      config,
    };
    try {
      await api(`/admin/realms/${orgId}/identity-provider/instances`, { method: "POST", body });
      $("idp-form").reset();
      $("idp-jit").checked = true;
      toast("Identity provider added");
      loadIdentityProviders();
    } catch (err) {
      $("idp-client-secret").value = "";
      toast(err.message, true);
    }
  });

  $("saml-idp-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = {
      alias: $("saml-idp-alias").value.trim(),
      displayName: $("saml-idp-name").value.trim(),
      enabled: true,
      jitProvisioning: true,
      wantAssertionsSigned: true,
    };
    const md = $("saml-idp-metadata").value.trim();
    const entity = $("saml-idp-entity").value.trim();
    const sso = $("saml-idp-sso").value.trim();
    const cert = $("saml-idp-cert").value.trim();
    if (md) body.metadataXml = md;
    if (entity) body.entityId = entity;
    if (sso) body.ssoUrl = sso;
    if (cert) body.x509CertPem = cert;
    try {
      await api("/organizations/current/saml/providers", { method: "POST", body });
      $("saml-idp-form").reset();
      toast("SAML provider added");
      loadIdentityProviders();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("saml-sp-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = {
      entityId: $("saml-sp-entity").value.trim(),
      acsUrl: $("saml-sp-acs").value.trim(),
      signResponse: $("saml-sp-sign-resp").checked,
      signAssertion: $("saml-sp-sign-assert").checked,
      enabled: true,
    };
    const slo = $("saml-sp-slo").value.trim();
    if (slo) body.sloUrl = slo;
    try {
      await api("/organizations/current/saml/clients", { method: "POST", body });
      $("saml-sp-form").reset();
      $("saml-sp-sign-resp").checked = true;
      $("saml-sp-sign-assert").checked = true;
      toast("SAML SP client registered");
      loadIdentityProviders();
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
      loadUsers();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("desktop-client-preset-btn").addEventListener("click", () => {
    $("client-name").value = "Hekatekey Desktop";
    $("client-auth").value = "none";
    $("client-app-type").value = "native";
    $("client-redirects").value = "http://127.0.0.1/callback, http://[::1]/callback";
    $("client-scopes").value = "openid profile email realm-admin offline_access";
    toast("Desktop PKCE preset filled — click Create Client to generate its Client ID");
  });

  $("client-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgId = seg(state.me.organization.organizationId);
    const redirects = $("client-redirects")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const authMethod = $("client-auth").value;
    const appType = $("client-app-type") ? $("client-app-type").value : "web";
    const grantTypes = redirects.length
      ? ["authorization_code", "refresh_token"]
      : ["client_credentials"];
    const metadata = {
      client_name: $("client-name").value.trim(),
      application_type: appType,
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
      } else if (created && created.clientId) {
        showSecret("Public Client ID (copy into Desktop / Native App)", created.clientId);
      }
      toast(`Client ${created.clientId} created`);
      loadClientsAndResources();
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
      loadClientsAndResources();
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
      loadIntegrations();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("scim-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgId = seg(state.me.organization.organizationId);
    try {
      const res = await api(`/admin/organizations/${orgId}/scim-tokens`, {
        method: "POST",
        body: { name: $("scim-name").value.trim() },
      });
      $("scim-name").value = "";
      if (res && res.token) showSecret("SCIM 2.0 Bearer Token (shown once)", res.token);
      toast("SCIM token minted");
      loadIntegrations();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("ssf-rotate-key-btn").addEventListener("click", async () => {
    try {
      await api("/admin/ssf/signing-keys/rotate", { method: "POST" });
      toast("SET signing key rotated");
      loadIntegrations();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("audit-filter").addEventListener("input", renderAuditTable);

  // UI Studio event wiring
  $("theme-scope").addEventListener("change", loadThemeStudio);
  $("preview-page").addEventListener("change", refreshPreview);
  $("theme-preview-btn").addEventListener("click", refreshPreview);

  $("add-footer-link-btn").addEventListener("click", () => {
    const label = $("footer-link-label").value.trim();
    const url = $("footer-link-url").value.trim();
    if (!label || !url) return;
    if (state.footerLinks.length >= 6) {
      toast("At most 6 footer links are allowed", true);
      return;
    }
    state.footerLinks.push({ label, url });
    $("footer-link-label").value = "";
    $("footer-link-url").value = "";
    renderFooterLinksList();
  });

  $("theme-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const scope = seg(currentUiScope());
    const payload = buildMergedThemePayload();
    try {
      const updated = await api(`/admin/ui/${scope}/theme`, { method: "PUT", body: payload });
      if (state.uiOverview) state.uiOverview.theme = updated;
      toast("Theme updated");
      await refreshPreview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("asset-upload-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const file = $("asset-file").files && $("asset-file").files[0];
    if (!file) return;
    const scope = seg(currentUiScope());
    const kind = encodeURIComponent($("asset-kind").value);
    try {
      const buf = await file.arrayBuffer();
      await api(`/admin/ui/${scope}/assets?kind=${kind}`, {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream" },
        body: buf,
      });
      $("asset-file").value = "";
      toast("Asset uploaded");
      await loadThemeStudio();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("css-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("css-error").hidden = true;
    const scope = seg(currentUiScope());
    try {
      await api(`/admin/ui/${scope}/css`, {
        method: "PUT",
        headers: { "Content-Type": "text/css" },
        body: $("css-editor").value,
      });
      toast("Custom CSS saved");
      await loadStudioCss();
      await refreshPreview();
    } catch (err) {
      $("css-error").textContent = err.message;
      $("css-error").hidden = false;
    }
  });

  $("css-reset-btn").addEventListener("click", async () => {
    const scope = seg(currentUiScope());
    try {
      await api(`/admin/ui/${scope}/css`, { method: "DELETE" });
      $("css-editor").value = "";
      $("css-error").hidden = true;
      toast("Custom CSS cleared");
      await loadStudioCss();
      await refreshPreview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("template-select").addEventListener("change", loadStudioTemplateList);
  $("template-load-btn").addEventListener("click", loadStudioTemplateList);

  $("template-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const box = $("template-problems");
    box.hidden = true;
    box.textContent = "";
    const scope = seg(currentUiScope());
    const name = $("template-select").value;
    if (!name) return;
    try {
      await api(`/admin/ui/${scope}/templates/${seg(name)}`, {
        method: "PUT",
        headers: { "Content-Type": "text/html" },
        body: $("template-editor").value,
      });
      toast(`Template ${name} saved`);
      await loadThemeStudio();
    } catch (err) {
      box.appendChild(el("strong", { text: err.message }));
      const probs = err.payload && Array.isArray(err.payload.problems) ? err.payload.problems : [];
      if (probs.length) {
        box.appendChild(el("ul", { class: "hk-problems-list" }, probs.map((p) => el("li", { text: p }))));
      }
      box.hidden = false;
    }
  });

  $("template-reset-btn").addEventListener("click", async () => {
    const scope = seg(currentUiScope());
    const name = $("template-select").value;
    if (!name) return;
    try {
      await api(`/admin/ui/${scope}/templates/${seg(name)}`, { method: "DELETE" });
      toast(`Template ${name} reset to default`);
      await loadThemeStudio();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("i18n-locale-select").addEventListener("change", renderI18nOverrides);

  $("i18n-add-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const locale = $("i18n-locale-select").value || "en";
    const key = $("i18n-key-input").value.trim();
    const val = $("i18n-val-input").value.trim();
    if (!key || !val) return;
    const payload = buildMergedThemePayload();
    if (!payload.text) payload.text = {};
    if (!payload.text[locale]) payload.text[locale] = {};
    payload.text[locale][key] = val;
    try {
      const updated = await api(`/admin/ui/${seg(currentUiScope())}/theme`, { method: "PUT", body: payload });
      if (state.uiOverview) state.uiOverview.theme = updated;
      $("i18n-key-input").value = "";
      $("i18n-val-input").value = "";
      toast("Text override saved");
      renderI18nOverrides();
      await refreshPreview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  boot();
})();
