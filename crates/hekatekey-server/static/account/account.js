(() => {
  "use strict";

  const ALLOWED_TABS = new Set(["profile", "security", "sessions", "applications"]);
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

  function parseRealmFromPath() {
    const match = (window.location.pathname || "").match(/^\/realms\/([^/]+)\/account\/?$/);
    if (!match) return null;
    try {
      const decoded = decodeURIComponent(match[1]).trim();
      return decoded || null;
    } catch (_) {
      return match[1].trim() || null;
    }
  }

  const REQUESTED_REALM = parseRealmFromPath();

  const I18N = {
    en: {
      "brand.badge": "Account",
      "auth.title": "Sign in to Your Account",
      "auth.subtitle": "Manage your profile, password, authenticator app, passkeys, sessions, and connected apps.",
      "auth.email": "Email",
      "auth.password": "Password",
      "auth.submit": "Sign in",
      "auth.forgot": "Forgot your password?",
      "auth.or": "or",
      "auth.passkey": "Sign in with passkey",
      "auth.passkey_unsupported": "This browser does not support passkeys (WebAuthn).",
      "auth.passkey_cancelled": "Passkey assertion cancelled.",
      "auth.passkey_reg_cancelled": "Passkey registration cancelled.",
      "auth.passkey_failed": "Passkey sign-in failed.",
      "auth.passkey_reg_failed": "Passkey registration failed.",
      "auth.session_expired": "Your session expired. Sign in again to continue.",
      "auth.reauth_required": "Please sign in again to complete this security action.",
      "auth.mfa_help": "Enter the 6-digit authenticator code or a backup code.",
      "auth.mfa_code": "Verification code",
      "auth.verify": "Verify",
      "auth.signout": "Sign out",
      "nav.profile": "Personal Info",
      "nav.security": "Account Security",
      "nav.sessions": "Device Activity",
      "nav.applications": "Applications",
      "common.refresh": "Refresh",
      "common.dismiss": "Dismiss",
      "common.remove": "Remove",
      "common.revoke": "Revoke",
      "common.signout": "Sign out",
      "theme.auto": "Auto",
      "theme.dark": "Dark",
      "theme.light": "Light",
      "theme.label_prefix": "Theme",
      "realm.mismatch_title": "Realm mismatch",
      "realm.signout_switch": "Sign out",
      "realm.mismatch_msg": "You opened realm \"{requested}\", but this session is signed in to \"{current}\". Sign out to access the requested realm.",
      "mfa.backup_once": "Recovery backup codes — save them now (shown once)",
      "profile.heading": "Personal Information",
      "profile.email": "Email (read-only)",
      "profile.username": "Preferred Username",
      "profile.given": "First Name",
      "profile.family": "Last Name",
      "profile.name": "Display Name",
      "profile.phone": "Phone (E.164)",
      "profile.locale": "Locale",
      "profile.zoneinfo": "Time Zone",
      "profile.save": "Save Profile",
      "profile.verified": "Verified",
      "profile.unverified": "Unverified",
      "profile.updated": "Profile updated",
      "security.password": "Change Password",
      "security.password_help": "Changing your password signs out all other active sessions.",
      "security.pw_current": "Current Password",
      "security.pw_new": "New Password",
      "security.pw_submit": "Update Password",
      "security.pw_updated": "Password updated",
      "security.totp": "Authenticator App (TOTP)",
      "security.totp_enabled": "Enabled",
      "security.totp_disabled": "Not enabled",
      "security.totp_active_desc": "Authenticator app active ({count} unused backup codes remaining).",
      "security.totp_inactive_desc": "Add a 6-digit TOTP authenticator app for two-factor sign-in.",
      "security.totp_enroll_pw_label": "Current password to start setup",
      "security.totp_code_label": "6-digit code",
      "security.totp_manage_code_label": "Current TOTP or backup code (optional)",
      "security.totp_start": "Set Up Authenticator",
      "security.totp_manual": "Manual setup key",
      "security.totp_confirm": "Verify & Enable",
      "security.totp_regen": "Regenerate Backup Codes",
      "security.totp_disable": "Disable TOTP",
      "security.totp_enabled_toast": "Authenticator app enabled",
      "security.totp_disabled_toast": "Authenticator app disabled",
      "security.totp_regen_toast": "Backup codes regenerated",
      "security.totp_regen_confirm": "Generate new backup codes? Previously issued backup codes will stop working.",
      "security.totp_disable_confirm": "Disable two-factor authentication (TOTP) on your account?",
      "security.passkeys": "Passkeys (WebAuthn)",
      "security.passkeys_help": "Register Touch ID, Face ID, Windows Hello, or a hardware security key for passwordless sign-in.",
      "security.passkey_label_placeholder": "Passkey label (e.g. MacBook Touch ID)",
      "security.passkeys_add": "Register Passkey",
      "security.passkeys_empty": "No passkeys registered yet.",
      "security.passkey_registered": "Passkey registered",
      "security.passkey_removed": "Passkey removed",
      "security.passkey_remove_confirm": "Remove passkey \"{label}\"?",
      "table.label": "Label",
      "table.algorithm": "Algorithm",
      "table.created": "Created",
      "table.last_used": "Last Used",
      "table.actions": "Actions",
      "table.session": "Session",
      "table.ip": "IP",
      "table.status": "Status",
      "table.last_seen": "Last Seen",
      "table.application": "Application",
      "table.scopes": "Scopes",
      "table.granted": "Granted",
      "sessions.heading": "Active Sessions",
      "sessions.revoke_others": "Sign Out Other Devices",
      "sessions.revoke_others_confirm": "Sign out all other active sessions on your account?",
      "sessions.current": "Current device",
      "sessions.active": "Active",
      "sessions.empty": "No active sessions.",
      "sessions.revoked": "Session revoked",
      "sessions.revoked_others": "Signed out {count} other session(s)",
      "apps.heading": "Connected Applications",
      "apps.help": "Applications you granted access to your account. Revoking access forces consent on next sign-in.",
      "apps.empty": "No connected applications yet.",
      "apps.revoked": "Application access revoked",
      "apps.revoke_confirm": "Revoke access for \"{name}\"? You will be asked for consent on next sign-in.",
      "apps.blocked_mismatch": "Application management is paused while this session does not match the requested realm.",
    },
    "pt-BR": {
      "brand.badge": "Conta",
      "auth.title": "Entrar na Sua Conta",
      "auth.subtitle": "Gerencie seu perfil, senha, aplicativo autenticador, chaves de acesso, sessões e aplicativos conectados.",
      "auth.email": "E-mail",
      "auth.password": "Senha",
      "auth.submit": "Entrar",
      "auth.forgot": "Esqueceu sua senha?",
      "auth.or": "ou",
      "auth.passkey": "Entrar com chave de acesso",
      "auth.passkey_unsupported": "Este navegador não oferece suporte a chaves de acesso (WebAuthn).",
      "auth.passkey_cancelled": "Autenticação por chave de acesso cancelada.",
      "auth.passkey_reg_cancelled": "Registro da chave de acesso cancelado.",
      "auth.passkey_failed": "Falha ao entrar com chave de acesso.",
      "auth.passkey_reg_failed": "Falha ao registrar chave de acesso.",
      "auth.session_expired": "Sua sessão expirou. Entre novamente para continuar.",
      "auth.reauth_required": "Entre novamente para concluir esta ação de segurança.",
      "auth.mfa_help": "Informe o código de 6 dígitos do autenticador ou um código de recuperação.",
      "auth.mfa_code": "Código de verificação",
      "auth.verify": "Verificar",
      "auth.signout": "Sair",
      "nav.profile": "Dados Pessoais",
      "nav.security": "Segurança da Conta",
      "nav.sessions": "Dispositivos e Sessões",
      "nav.applications": "Aplicativos",
      "common.refresh": "Atualizar",
      "common.dismiss": "Fechar",
      "common.remove": "Remover",
      "common.revoke": "Revogar",
      "common.signout": "Sair",
      "theme.auto": "Auto",
      "theme.dark": "Escuro",
      "theme.light": "Claro",
      "theme.label_prefix": "Tema",
      "realm.mismatch_title": "Realm diferente da sessão atual",
      "realm.signout_switch": "Sair da sessão",
      "realm.mismatch_msg": "Você abriu o realm \"{requested}\", mas esta sessão está conectada em \"{current}\". Saia para acessar o realm solicitado.",
      "mfa.backup_once": "Códigos de recuperação — salve agora (exibidos uma única vez)",
      "profile.heading": "Informações Pessoais",
      "profile.email": "E-mail (somente leitura)",
      "profile.username": "Nome de Usuário",
      "profile.given": "Nome",
      "profile.family": "Sobrenome",
      "profile.name": "Nome de Exibição",
      "profile.phone": "Telefone (E.164)",
      "profile.locale": "Idioma",
      "profile.zoneinfo": "Fuso Horário",
      "profile.save": "Salvar Perfil",
      "profile.verified": "Verificado",
      "profile.unverified": "Não verificado",
      "profile.updated": "Perfil atualizado",
      "security.password": "Alterar Senha",
      "security.password_help": "Alterar sua senha encerra todas as outras sessões ativas.",
      "security.pw_current": "Senha Atual",
      "security.pw_new": "Nova Senha",
      "security.pw_submit": "Atualizar Senha",
      "security.pw_updated": "Senha atualizada",
      "security.totp": "Aplicativo Autenticador (TOTP)",
      "security.totp_enabled": "Ativado",
      "security.totp_disabled": "Desativado",
      "security.totp_active_desc": "Aplicativo autenticador ativo ({count} códigos de recuperação restantes).",
      "security.totp_inactive_desc": "Adicione um aplicativo autenticador TOTP de 6 dígitos para verificação em duas etapas.",
      "security.totp_enroll_pw_label": "Senha atual para iniciar configuração",
      "security.totp_code_label": "Código de 6 dígitos",
      "security.totp_manage_code_label": "Código TOTP ou de recuperação (opcional)",
      "security.totp_start": "Configurar Autenticador",
      "security.totp_manual": "Chave manual",
      "security.totp_confirm": "Verificar e Ativar",
      "security.totp_regen": "Gerar Novos Códigos",
      "security.totp_disable": "Desativar TOTP",
      "security.totp_enabled_toast": "Aplicativo autenticador ativado",
      "security.totp_disabled_toast": "Aplicativo autenticador desativado",
      "security.totp_regen_toast": "Códigos de recuperação regenerados",
      "security.totp_regen_confirm": "Gerar novos códigos de recuperação? Os códigos anteriores deixarão de funcionar.",
      "security.totp_disable_confirm": "Desativar a autenticação em duas etapas (TOTP) da sua conta?",
      "security.passkeys": "Chaves de Acesso (Passkeys)",
      "security.passkeys_help": "Registre Touch ID, Face ID, Windows Hello ou uma chave de segurança física para entrar sem senha.",
      "security.passkey_label_placeholder": "Rótulo da chave (ex.: MacBook Touch ID)",
      "security.passkeys_add": "Registrar Chave de Acesso",
      "security.passkeys_empty": "Nenhuma chave de acesso registrada.",
      "security.passkey_registered": "Chave de acesso registrada",
      "security.passkey_removed": "Chave de acesso removida",
      "security.passkey_remove_confirm": "Remover chave de acesso \"{label}\"?",
      "table.label": "Rótulo",
      "table.algorithm": "Algoritmo",
      "table.created": "Criada em",
      "table.last_used": "Último uso",
      "table.actions": "Ações",
      "table.session": "Sessão",
      "table.ip": "IP",
      "table.status": "Status",
      "table.last_seen": "Último acesso",
      "table.application": "Aplicativo",
      "table.scopes": "Escopos",
      "table.granted": "Autorizado em",
      "sessions.heading": "Sessões Ativas",
      "sessions.revoke_others": "Encerrar Outros Dispositivos",
      "sessions.revoke_others_confirm": "Encerrar todas as outras sessões ativas da sua conta?",
      "sessions.current": "Dispositivo atual",
      "sessions.active": "Ativa",
      "sessions.empty": "Nenhuma sessão ativa.",
      "sessions.revoked": "Sessão encerrada",
      "sessions.revoked_others": "{count} outra(s) sessão(ões) encerrada(s)",
      "apps.heading": "Aplicativos Conectados",
      "apps.help": "Aplicativos autorizados na sua conta. Revogar exige novo consentimento no próximo acesso.",
      "apps.empty": "Nenhum aplicativo conectado.",
      "apps.revoked": "Acesso do aplicativo revogado",
      "apps.revoke_confirm": "Revogar acesso de \"{name}\"? Será necessário consentir novamente no próximo acesso.",
      "apps.blocked_mismatch": "O gerenciamento de aplicativos fica pausado enquanto esta sessão não corresponde ao realm solicitado.",
    },
  };

  const state = {
    lang: localStorage.getItem("hk_account_lang") || ((navigator.language || "").startsWith("pt") ? "pt-BR" : "en"),
    theme: localStorage.getItem("hk_account_theme") || "auto",
    tab: "profile",
    pendingTab: null,
    me: null,
    profile: null,
    mfaChallenge: null,
    realmSwitchTried: false,
    realmMismatch: false,
    realmMismatchInfo: null,
  };

  const $ = (id) => document.getElementById(id);
  const seg = (v) => encodeURIComponent(String(v));

  function t(key, vars) {
    let out = (I18N[state.lang] && I18N[state.lang][key]) || I18N.en[key] || key;
    if (vars) {
      Object.entries(vars).forEach(([k, v]) => {
        out = out.replace(`{${k}}`, String(v));
      });
    }
    return out;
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
    document.querySelectorAll("[data-i18n-placeholder]").forEach((node) => {
      node.setAttribute("placeholder", t(node.getAttribute("data-i18n-placeholder")));
    });
    const next = state.lang === "en" ? "PT-BR" : "EN";
    $("lang-toggle").textContent = next;
    $("auth-lang-toggle").textContent = next;
    $("page-title").textContent = t(`nav.${state.tab}`);
    if (state.realmMismatch && state.realmMismatchInfo) {
      $("realm-mismatch-text").textContent = t("realm.mismatch_msg", {
        requested: state.realmMismatchInfo.requested,
        current: state.realmMismatchInfo.currentName,
      });
    }
    applyThemeLabels();
  }

  function applyTheme() {
    document.documentElement.setAttribute("data-theme", state.theme);
    applyThemeLabels();
  }

  function cycleTheme() {
    state.theme = state.theme === "auto" ? "dark" : state.theme === "dark" ? "light" : "auto";
    localStorage.setItem("hk_account_theme", state.theme);
    applyTheme();
  }

  function toggleLang() {
    state.lang = state.lang === "en" ? "pt-BR" : "en";
    localStorage.setItem("hk_account_lang", state.lang);
    applyI18n();
    if (state.me) loadActiveTab();
  }

  function toast(msg, isErr = false) {
    const node = document.createElement("div");
    node.className = isErr ? "ac-toast ac-toast-err" : "ac-toast";
    node.textContent = msg;
    $("toast-region").appendChild(node);
    setTimeout(() => node.remove(), 4200);
  }

  async function withBusy(btn, fn) {
    if (btn) btn.disabled = true;
    try {
      return await fn();
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function clearSecrets() {
    $("backup-codes-value").textContent = "";
    $("backup-codes-banner").hidden = true;
    $("totp-manual-secret").textContent = "";
    $("account-totp-qr").textContent = "";
    $("totp-confirm-panel").hidden = true;
  }

  function clearSensitiveInputs() {
    [
      "login-password",
      "mfa-code",
      "pw-current",
      "pw-new",
      "totp-enroll-password",
      "totp-confirm-code",
      "totp-manage-password",
      "totp-manage-code",
    ].forEach((id) => {
      const node = $(id);
      if (node) node.value = "";
    });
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
    if (body !== undefined && typeof body !== "string") {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(body);
    }
    const res = await fetch(path, Object.assign({ credentials: "same-origin" }, opts, { headers, body }));
    if (res.status === 204) return null;
    const text = await res.text();
    let json = null;
    if (text && (text.startsWith("{") || text.startsWith("["))) {
      try { json = JSON.parse(text); } catch (_) { json = null; }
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
        state.pendingTab = state.tab;
        showAuth(res.status === 403 ? t("auth.reauth_required") : t("auth.session_expired"));
      }
      throw err;
    }
    return json !== null ? json : text;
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

  function badge(text, tone = "") {
    return el("span", { class: tone ? `ac-badge ac-badge-${tone}` : "ac-badge", text });
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    try { return new Date(iso).toLocaleString(state.lang); } catch (_) { return String(iso); }
  }

  function renderTable(containerId, headers, rows, emptyText) {
    const wrap = $(containerId);
    wrap.textContent = "";
    if (!rows.length) {
      wrap.appendChild(el("p", { class: "ac-muted", text: emptyText }));
      return;
    }
    const thead = el("thead", null, [el("tr", null, headers.map((h) => el("th", { text: h })))]);
    const tbody = el("tbody", null, rows.map((cols) => el("tr", null, cols.map((cell) => el("td", null, [cell])))));
    wrap.appendChild(el("table", { class: "ac-table" }, [thead, tbody]));
  }

  function renderQrSvg(svgEl, width, pathD) {
    const ns = "http://www.w3.org/2000/svg";
    svgEl.textContent = "";
    svgEl.setAttribute("viewBox", `0 0 ${width} ${width}`);
    const bg = document.createElementNS(ns, "rect");
    bg.setAttribute("width", String(width));
    bg.setAttribute("height", String(width));
    bg.setAttribute("fill", "#ffffff");
    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", pathD);
    path.setAttribute("fill", "#0d0d0f");
    svgEl.appendChild(bg);
    svgEl.appendChild(path);
  }

  function showBackupCodes(codes) {
    if (!Array.isArray(codes) || !codes.length) return;
    $("backup-codes-value").textContent = codes.join("\n");
    $("backup-codes-banner").hidden = false;
  }

  function showRealmMismatch(requested, currentName) {
    state.realmMismatch = true;
    state.realmMismatchInfo = { requested, currentName };
    $("realm-mismatch-text").textContent = t("realm.mismatch_msg", {
      requested,
      current: currentName,
    });
    $("realm-mismatch-banner").hidden = false;
  }

  function clearRealmMismatch() {
    state.realmMismatch = false;
    state.realmMismatchInfo = null;
    $("realm-mismatch-text").textContent = "";
    $("realm-mismatch-banner").hidden = true;
  }

  function showAuth(message = "") {
    clearSecrets();
    clearSensitiveInputs();
    clearRealmMismatch();
    state.me = null;
    state.profile = null;
    state.mfaChallenge = null;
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

  async function ensureRequestedRealm(me) {
    clearRealmMismatch();
    if (!REQUESTED_REALM) return me;
    try {
      const resolved = await api(`/account/api/realm?name=${encodeURIComponent(REQUESTED_REALM)}`, {
        skipAuthRedirect: true,
      });
      if (resolved && resolved.organizationId && resolved.organizationId !== me.organization.organizationId) {
        if (!state.realmSwitchTried) {
          state.realmSwitchTried = true;
          try {
            const switched = await api("/auth/switch-organization", {
              method: "POST",
              body: { organizationId: resolved.organizationId },
              skipAuthRedirect: true,
            });
            return switched;
          } catch (err) {
            if (err.status === 403 && err.payload && err.payload.code === "sign_in_again") {
              showAuth(t("auth.reauth_required"));
              return null;
            }
            showRealmMismatch(REQUESTED_REALM, me.organization.name);
            return me;
          }
        }
        showRealmMismatch(REQUESTED_REALM, me.organization.name);
      }
      return me;
    } catch (_) {
      showRealmMismatch(REQUESTED_REALM, me.organization.name);
      return me;
    }
  }

  async function enterApp(rawMe) {
    clearSecrets();
    clearSensitiveInputs();
    state.mfaChallenge = null;
    state.me = rawMe;
    const me = await ensureRequestedRealm(rawMe);
    if (!me) return;
    state.me = me;
    $("auth-view").hidden = true;
    $("app-view").hidden = false;
    $("user-email").textContent = me.user.email || me.user.userId;
    $("user-org-role").textContent = `${me.organization.name} · ${me.organization.role}`;
    $("sidebar-org-label").textContent = me.organization.name;
    $("page-subtitle").textContent = me.user.email || "";
    const hashTab = (window.location.hash || "").replace(/^#/, "").trim();
    const targetTab = state.pendingTab || (ALLOWED_TABS.has(hashTab) ? hashTab : "profile");
    state.pendingTab = null;
    switchTab(targetTab);
  }

  function switchTab(tab) {
    const safe = ALLOWED_TABS.has(tab) ? tab : "profile";
    state.tab = safe;
    clearSecrets();
    clearSensitiveInputs();
    document.querySelectorAll(".ac-nav-item").forEach((b) => {
      const active = b.dataset.tab === safe;
      b.classList.toggle("is-active", active);
      if (active) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    document.querySelectorAll(".ac-tab").forEach((s) => {
      s.hidden = s.id !== `tab-${safe}`;
    });
    $("page-title").textContent = t(`nav.${safe}`);
    history.replaceState(null, "", `#${safe}`);
    loadActiveTab();
  }

  async function loadActiveTab() {
    if (!state.me) return;
    if (state.tab === "profile") await loadProfile();
    if (state.tab === "security") await loadSecurity();
    if (state.tab === "sessions") await loadSessions();
    if (state.tab === "applications") await loadApplications();
  }

  async function loadProfile() {
    state.profile = null;
    $("profile-save-btn").disabled = true;
    try {
      const p = await api("/auth/profile");
      state.profile = p || {};
      $("profile-save-btn").disabled = false;
      $("prof-email").value = p.email || state.me.user.email || "";
      $("prof-username").value = p.preferredUsername || "";
      $("prof-given").value = p.givenName || "";
      $("prof-family").value = p.familyName || "";
      $("prof-name").value = p.name || "";
      $("prof-phone").value = p.phoneNumber || "";
      $("prof-locale").value = p.locale || "";
      $("prof-zoneinfo").value = p.zoneinfo || "";
      const b = $("profile-email-badge");
      b.textContent = p.emailVerified ? t("profile.verified") : t("profile.unverified");
      b.className = p.emailVerified ? "ac-badge ac-badge-ok" : "ac-badge ac-badge-gold";
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function loadSecurity() {
    try {
      const [mfa, pk] = await Promise.all([api("/auth/mfa"), api("/auth/passkeys")]);
      const statusBadge = $("totp-status-badge");
      if (mfa.enabled) {
        statusBadge.textContent = t("security.totp_enabled");
        statusBadge.className = "ac-badge ac-badge-ok";
        $("totp-status-text").textContent = t("security.totp_active_desc", {
          count: mfa.backupCodesRemaining,
        });
        $("totp-enroll-form").hidden = true;
        $("totp-confirm-panel").hidden = true;
        $("totp-manage-panel").hidden = false;
      } else {
        statusBadge.textContent = t("security.totp_disabled");
        statusBadge.className = "ac-badge ac-badge-gold";
        $("totp-status-text").textContent = t("security.totp_inactive_desc");
        $("totp-enroll-form").hidden = false;
        $("totp-manage-panel").hidden = true;
      }

      const list = (pk && pk.passkeys) || [];
      renderTable(
        "passkeys-table",
        [t("table.label"), t("table.algorithm"), t("table.created"), t("table.last_used"), t("table.actions")],
        list.map((cred) => [
          cred.label || "Passkey",
          el("code", { text: cred.algorithm || "ES256" }),
          fmtDate(cred.createdAt),
          fmtDate(cred.lastUsedAt),
          el("button", {
            class: "ac-btn ac-btn-danger ac-btn-sm",
            type: "button",
            text: t("common.remove"),
            onclick: async (ev) => {
              if (!confirm(t("security.passkey_remove_confirm", { label: cred.label || cred.id }))) return;
              await withBusy(ev.currentTarget, async () => {
                try {
                  await api(`/auth/passkeys/${seg(cred.id)}`, { method: "DELETE" });
                  toast(t("security.passkey_removed"));
                  loadSecurity();
                } catch (e) {
                  toast(e.message, true);
                }
              });
            },
          }),
        ]),
        t("security.passkeys_empty")
      );
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function loadSessions() {
    try {
      const sessions = await api("/auth/sessions");
      renderTable(
        "sessions-table",
        [t("table.session"), t("table.ip"), t("table.status"), t("table.last_seen"), t("table.actions")],
        sessions.map((s) => [
          el("code", { text: (s.sessionRef || "").slice(0, 14) }),
          s.ipAddress || "—",
          s.current ? badge(t("sessions.current"), "ok") : badge(t("sessions.active")),
          fmtDate(s.lastSeenAt || s.createdAt),
          el("button", {
            class: "ac-btn ac-btn-danger ac-btn-sm",
            type: "button",
            text: s.current ? t("common.signout") : t("common.revoke"),
            onclick: async (ev) => {
              await withBusy(ev.currentTarget, async () => {
                try {
                  await api(`/auth/sessions/${seg(s.sessionRef)}`, { method: "DELETE" });
                  if (s.current) {
                    showAuth();
                    return;
                  }
                  toast(t("sessions.revoked"));
                  loadSessions();
                } catch (e) {
                  toast(e.message, true);
                }
              });
            },
          }),
        ]),
        t("sessions.empty")
      );
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function loadApplications() {
    if (state.realmMismatch) {
      const wrap = $("applications-table");
      wrap.textContent = "";
      wrap.appendChild(el("p", { class: "ac-muted", text: t("apps.blocked_mismatch") }));
      return;
    }
    try {
      const apps = await api("/account/api/applications");
      renderTable(
        "applications-table",
        [t("table.application"), t("table.scopes"), t("table.granted"), t("table.actions")],
        apps.map((a) => [
          a.clientName || a.clientId,
          el("code", { text: (a.scopes || []).join(" ") || "openid" }),
          fmtDate(a.grantedAt),
          el("button", {
            class: "ac-btn ac-btn-danger ac-btn-sm",
            type: "button",
            text: t("common.revoke"),
            onclick: async (ev) => {
              if (!confirm(t("apps.revoke_confirm", { name: a.clientName || a.clientId }))) return;
              await withBusy(ev.currentTarget, async () => {
                try {
                  await api("/account/api/applications/revoke", {
                    method: "POST",
                    body: { clientId: a.clientId },
                  });
                  toast(t("apps.revoked"));
                  loadApplications();
                } catch (e) {
                  toast(e.message, true);
                }
              });
            },
          }),
        ]),
        t("apps.empty")
      );
    } catch (e) {
      toast(e.message, true);
    }
  }

  function loginOrganizationId() {
    return REQUESTED_REALM && UUID_RE.test(REQUESTED_REALM) ? REQUESTED_REALM : undefined;
  }

  // Event wiring
  window.addEventListener("pagehide", () => {
    clearSecrets();
    clearSensitiveInputs();
  });

  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("auth-error").hidden = true;
    await withBusy($("account-login-submit"), async () => {
      try {
        const body = {
          email: $("login-email").value.trim(),
          password: $("login-password").value,
        };
        const orgId = loginOrganizationId();
        if (orgId) body.organizationId = orgId;
        const res = await api("/auth/login", {
          method: "POST",
          body,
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
        state.realmSwitchTried = false;
        await enterApp(res);
      } catch (err) {
        $("login-password").value = "";
        $("auth-error").textContent = err.message;
        $("auth-error").hidden = false;
      }
    });
  });

  $("passkey-login-btn").addEventListener("click", async () => {
    $("auth-error").hidden = true;
    if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.get) {
      $("auth-error").textContent = t("auth.passkey_unsupported");
      $("auth-error").hidden = false;
      return;
    }
    await withBusy($("passkey-login-btn"), async () => {
      try {
        const email = $("login-email").value.trim();
        const orgId = loginOrganizationId();
        const startBody = {};
        if (email) startBody.email = email;
        if (orgId) startBody.organizationId = orgId;
        const start = await api("/auth/passkeys/login/start", {
          method: "POST",
          body: startBody,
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
        if (!cred || !cred.response) throw new Error(t("auth.passkey_cancelled"));
        const finishBody = {
          challengeId: start.challengeId,
          id: bytesToB64u(cred.rawId),
          clientDataJson: bytesToB64u(cred.response.clientDataJSON),
          authenticatorData: bytesToB64u(cred.response.authenticatorData),
          signature: bytesToB64u(cred.response.signature),
          userHandle: cred.response.userHandle ? bytesToB64u(cred.response.userHandle) : null,
        };
        if (orgId) finishBody.organizationId = orgId;
        const finished = await api("/auth/passkeys/login/finish", {
          method: "POST",
          body: finishBody,
          skipAuthRedirect: true,
        });
        if (finished && finished.mfaRequired && finished.challengeToken) {
          state.mfaChallenge = finished.challengeToken;
          $("login-password").value = "";
          $("login-form").hidden = true;
          $("mfa-form").hidden = false;
          $("mfa-code").focus();
          return;
        }
        state.realmSwitchTried = false;
        await enterApp(finished);
      } catch (err) {
        $("auth-error").textContent = err.message || t("auth.passkey_failed");
        $("auth-error").hidden = false;
      }
    });
  });

  $("mfa-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("auth-error").hidden = true;
    await withBusy($("account-mfa-submit"), async () => {
      try {
        const res = await api("/auth/mfa/verify", {
          method: "POST",
          body: { challengeToken: state.mfaChallenge, code: $("mfa-code").value.trim() },
          skipAuthRedirect: true,
        });
        state.realmSwitchTried = false;
        await enterApp(res);
      } catch (err) {
        $("mfa-code").value = "";
        $("auth-error").textContent = err.message;
        $("auth-error").hidden = false;
      }
    });
  });

  async function doSignOut() {
    clearSecrets();
    clearSensitiveInputs();
    state.realmSwitchTried = false;
    await api("/auth/logout", { method: "POST", skipAuthRedirect: true }).catch(() => null);
    showAuth();
  }

  $("logout-btn").addEventListener("click", doSignOut);
  $("realm-mismatch-signout").addEventListener("click", doSignOut);

  document.querySelectorAll(".ac-nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  $("refresh-btn").addEventListener("click", loadActiveTab);
  $("lang-toggle").addEventListener("click", toggleLang);
  $("auth-lang-toggle").addEventListener("click", toggleLang);
  $("theme-toggle").addEventListener("click", cycleTheme);
  $("auth-theme-toggle").addEventListener("click", cycleTheme);
  $("backup-codes-close").addEventListener("click", clearSecrets);

  $("profile-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.profile) return;
    const opt = (id) => {
      const v = $(id).value.trim();
      return v || null;
    };
    // Preserve every non-form ProfileDocument attribute (middleName, nickname,
    // profile, picture, website, gender, birthdate, address) and strip read-only /
    // operator-only fields before PUT /auth/profile.
    const merged = Object.assign({}, state.profile, {
      preferredUsername: opt("prof-username"),
      givenName: opt("prof-given"),
      familyName: opt("prof-family"),
      name: opt("prof-name"),
      phoneNumber: opt("prof-phone"),
      locale: opt("prof-locale"),
      zoneinfo: opt("prof-zoneinfo"),
    });
    delete merged.email;
    delete merged.emailVerified;
    delete merged.phoneNumberVerified;

    await withBusy($("profile-save-btn"), async () => {
      try {
        await api("/auth/profile", { method: "PUT", body: merged });
        toast(t("profile.updated"));
        await loadProfile();
      } catch (err) {
        toast(err.message, true);
      }
    });
  });

  $("password-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await withBusy($("password-save-btn"), async () => {
      try {
        await api("/auth/password", {
          method: "POST",
          body: {
            currentPassword: $("pw-current").value,
            newPassword: $("pw-new").value,
          },
        });
        toast(t("security.pw_updated"));
      } catch (err) {
        toast(err.message, true);
      } finally {
        $("pw-current").value = "";
        $("pw-new").value = "";
      }
    });
  });

  $("totp-enroll-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await withBusy($("totp-enroll-btn"), async () => {
      try {
        const enrolled = await api("/auth/mfa/enroll", {
          method: "POST",
          body: { password: $("totp-enroll-password").value },
        });
        $("totp-manual-secret").textContent = enrolled.secret;
        const qr = await api("/account/api/totp-qr", {
          method: "POST",
          body: { otpauthUrl: enrolled.otpauthUrl },
        });
        renderQrSvg($("account-totp-qr"), qr.width, qr.path);
        $("totp-enroll-form").hidden = true;
        $("totp-confirm-panel").hidden = false;
        $("totp-confirm-code").focus();
      } catch (err) {
        toast(err.message, true);
      } finally {
        $("totp-enroll-password").value = "";
      }
    });
  });

  $("totp-confirm-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await withBusy($("totp-confirm-btn"), async () => {
      try {
        const res = await api("/auth/mfa/confirm", {
          method: "POST",
          body: { code: $("totp-confirm-code").value.trim() },
        });
        $("totp-manual-secret").textContent = "";
        $("account-totp-qr").textContent = "";
        $("totp-confirm-panel").hidden = true;
        showBackupCodes(res.backupCodes);
        toast(t("security.totp_enabled_toast"));
        loadSecurity();
      } catch (err) {
        toast(err.message, true);
      } finally {
        $("totp-confirm-code").value = "";
      }
    });
  });

  function readStepUpBody() {
    const body = {};
    const pw = $("totp-manage-password").value;
    const code = $("totp-manage-code").value.trim();
    if (pw) body.password = pw;
    if (code) body.code = code;
    return body;
  }

  $("totp-regen-btn").addEventListener("click", async () => {
    if (!confirm(t("security.totp_regen_confirm"))) return;
    await withBusy($("totp-regen-btn"), async () => {
      try {
        const res = await api("/auth/mfa/backup-codes", {
          method: "POST",
          body: readStepUpBody(),
        });
        showBackupCodes(res.backupCodes);
        toast(t("security.totp_regen_toast"));
        loadSecurity();
      } catch (err) {
        toast(err.message, true);
      } finally {
        $("totp-manage-password").value = "";
        $("totp-manage-code").value = "";
      }
    });
  });

  $("totp-stepup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!confirm(t("security.totp_disable_confirm"))) return;
    await withBusy($("totp-disable-btn"), async () => {
      try {
        await api("/auth/mfa/disable", {
          method: "POST",
          body: readStepUpBody(),
        });
        clearSecrets();
        toast(t("security.totp_disabled_toast"));
        loadSecurity();
      } catch (err) {
        toast(err.message, true);
      } finally {
        $("totp-manage-password").value = "";
        $("totp-manage-code").value = "";
      }
    });
  });

  $("passkey-register-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.create) {
      toast(t("auth.passkey_unsupported"), true);
      return;
    }
    await withBusy($("passkey-register-btn"), async () => {
      try {
        const start = await api("/auth/passkeys/register/start", {
          method: "POST",
          body: { requireResidentKey: true },
        });
        const opts = start.options;
        const publicKey = Object.assign({}, opts, {
          challenge: b64uToBytes(opts.challenge),
          user: Object.assign({}, opts.user, { id: b64uToBytes(opts.user.id) }),
        });
        if (Array.isArray(publicKey.excludeCredentials)) {
          publicKey.excludeCredentials = publicKey.excludeCredentials.map((c) =>
            Object.assign({}, c, { id: typeof c.id === "string" ? b64uToBytes(c.id) : c.id })
          );
        }
        const cred = await navigator.credentials.create({ publicKey });
        if (!cred || !cred.response) throw new Error(t("auth.passkey_reg_cancelled"));
        const transports = typeof cred.response.getTransports === "function" ? cred.response.getTransports() : [];
        const label = $("passkey-label-input").value.trim();
        await api("/auth/passkeys/register/finish", {
          method: "POST",
          body: {
            challengeId: start.challengeId,
            label: label || null,
            id: bytesToB64u(cred.rawId),
            clientDataJson: bytesToB64u(cred.response.clientDataJSON),
            attestationObject: bytesToB64u(cred.response.attestationObject),
            transports,
          },
        });
        $("passkey-label-input").value = "";
        toast(t("security.passkey_registered"));
        loadSecurity();
      } catch (err) {
        toast(err.message || t("auth.passkey_reg_failed"), true);
      }
    });
  });

  $("revoke-others-btn").addEventListener("click", async () => {
    if (!confirm(t("sessions.revoke_others_confirm"))) return;
    await withBusy($("revoke-others-btn"), async () => {
      try {
        const res = await api("/auth/sessions/revoke-others", { method: "POST" });
        toast(t("sessions.revoked_others", { count: (res && res.revoked) || 0 }));
        loadSessions();
      } catch (err) {
        toast(err.message, true);
      }
    });
  });

  window.addEventListener("hashchange", () => {
    if (!state.me) return;
    const raw = (window.location.hash || "").replace(/^#/, "").trim();
    if (ALLOWED_TABS.has(raw) && raw !== state.tab) {
      switchTab(raw);
    }
  });

  async function boot() {
    applyTheme();
    applyI18n();
    try {
      const me = await api("/auth/me", { skipAuthRedirect: true });
      await enterApp(me);
    } catch (_) {
      showAuth();
    }
  }

  boot();
})();
