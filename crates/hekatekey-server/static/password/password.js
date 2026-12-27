(() => {
  "use strict";

  const PAGE = document.documentElement.getAttribute("data-page") || "forgot";

  // Extract single-use token IMMEDIATELY on load into closure memory and scrub the URL
  // before any user action or subresource/navigation can expose it in history or Referer.
  let resetToken = null;
  let inviteToken = null;
  let inviteMfaChallenge = null;
  if (PAGE === "reset") {
    const hashParams = new URLSearchParams((window.location.hash || "").replace(/^#/, ""));
    const searchParams = new URLSearchParams(window.location.search || "");
    const raw = (hashParams.get("token") || searchParams.get("token") || "").trim();
    if (raw) {
      resetToken = raw;
    }
    if (window.location.hash || window.location.search) {
      history.replaceState(null, "", window.location.pathname || "/reset-password");
    }
  } else if (PAGE === "invite") {
    const pathMatch = (window.location.pathname || "").match(/^\/invite\/([^/]+)\/?$/);
    const hashParams = new URLSearchParams((window.location.hash || "").replace(/^#/, ""));
    const searchParams = new URLSearchParams(window.location.search || "");
    let raw = "";
    if (pathMatch && pathMatch[1]) {
      try {
        raw = decodeURIComponent(pathMatch[1]).trim();
      } catch (_) {
        raw = pathMatch[1].trim();
      }
    } else {
      raw = (hashParams.get("token") || searchParams.get("token") || "").trim();
    }
    if (raw && raw !== "." && raw !== ".." && /^[A-Za-z0-9._~-]+$/.test(raw)) {
      inviteToken = raw;
    }
    if (pathMatch || window.location.hash || window.location.search) {
      history.replaceState(null, "", "/invite");
    }
  }

  const I18N = {
    en: {
      "common.email": "Email",
      "common.back_account": "Back to Account",
      "common.back_console": "Back to Console",
      "theme.prefix": "Theme",
      "theme.auto": "auto",
      "theme.dark": "dark",
      "theme.light": "light",
      "forgot.title": "Reset your password",
      "forgot.lead": "Enter your account email and we will send a single-use link to set a new password.",
      "forgot.submit": "Send reset link",
      "forgot.sent": "If an account with that email exists, a link to reset its password has been sent.",
      "reset.title": "Choose a new password",
      "reset.lead": "Setting a new password signs out all existing sessions on your account.",
      "reset.new_password": "New password",
      "reset.confirm_password": "Confirm new password",
      "reset.submit": "Update password",
      "reset.request_new": "Request a new link",
      "reset.missing_token": "This password reset link is missing or invalid. Request a new link below.",
      "reset.mismatch": "The two password fields do not match.",
      "reset.done": "Your password has been updated and all previous sessions were signed out. You can sign in now.",
      "invite.title": "Accept your invitation",
      "invite.lead": "Join the organization using this single-use invitation link.",
      "invite.signed_in_as": "Signed in as",
      "invite.accept": "Accept invitation",
      "invite.switch_account": "Sign out to use another account",
      "invite.password_hint": "Enter your current password if you already have an account, or choose a new password to create one.",
      "invite.password": "Password",
      "invite.mfa_hint": "Your account joined the organization. Enter a 6-digit authenticator code or backup code to finish signing in.",
      "invite.mfa_code": "Verification code",
      "invite.mfa_verify": "Verify and continue",
      "invite.open_account": "Open Account Console",
      "invite.open_console": "Open Admin Console",
      "invite.missing_token": "This invitation link is missing or invalid. Ask an administrator for a new invitation.",
      "invite.sign_in_again": "Your session needs a fresh sign-in before accepting this invitation. Sign out below and enter your password.",
      "invite.done": "You have joined the organization and are now signed in.",
      "invite.done_org": "You have joined {org} and are now signed in.",
    },
    "pt-BR": {
      "common.email": "E-mail",
      "common.back_account": "Voltar para a Conta",
      "common.back_console": "Voltar para o Console",
      "theme.prefix": "Tema",
      "theme.auto": "automático",
      "theme.dark": "escuro",
      "theme.light": "claro",
      "forgot.title": "Redefinir sua senha",
      "forgot.lead": "Informe o e-mail da sua conta para receber um link de uso único e definir uma nova senha.",
      "forgot.submit": "Enviar link de redefinição",
      "forgot.sent": "Se existir uma conta com esse e-mail, enviamos um link para redefinir a senha.",
      "reset.title": "Escolha uma nova senha",
      "reset.lead": "Definir uma nova senha encerra todas as sessões ativas da sua conta.",
      "reset.new_password": "Nova senha",
      "reset.confirm_password": "Confirmar nova senha",
      "reset.submit": "Atualizar senha",
      "reset.request_new": "Solicitar um novo link",
      "reset.missing_token": "Este link de redefinição está ausente ou inválido. Solicite um novo link abaixo.",
      "reset.mismatch": "Os dois campos de senha não coincidem.",
      "reset.done": "Sua senha foi atualizada e todas as sessões anteriores foram encerradas. Você já pode entrar.",
      "invite.title": "Aceitar seu convite",
      "invite.lead": "Entre na organização usando este link de convite de uso único.",
      "invite.signed_in_as": "Conectado como",
      "invite.accept": "Aceitar convite",
      "invite.switch_account": "Sair para usar outra conta",
      "invite.password_hint": "Digite sua senha atual se já tiver uma conta, ou escolha uma nova senha para criar uma.",
      "invite.password": "Senha",
      "invite.mfa_hint": "Sua conta entrou na organização. Digite o código de 6 dígitos do autenticador ou um código de backup para concluir o login.",
      "invite.mfa_code": "Código de verificação",
      "invite.mfa_verify": "Verificar e continuar",
      "invite.open_account": "Abrir Console da Conta",
      "invite.open_console": "Abrir Console Administrativo",
      "invite.missing_token": "Este link de convite está ausente ou inválido. Solicite um novo convite a um administrador.",
      "invite.sign_in_again": "Sua sessão precisa de um novo login antes de aceitar este convite. Saia abaixo e digite sua senha.",
      "invite.done": "Você entrou na organização e já está conectado.",
      "invite.done_org": "Você entrou em {org} e já está conectado.",
    },
  };

  const state = {
    lang: localStorage.getItem("hk_console_lang") || ((navigator.language || "").startsWith("pt") ? "pt-BR" : "en"),
    theme: localStorage.getItem("hk_console_theme") || "auto",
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
    $("pw-lang-toggle").textContent = state.lang === "en" ? "PT-BR" : "EN";
    $("pw-theme-toggle").textContent = `${t("theme.prefix")}: ${t(`theme.${state.theme}`)}`;
  }

  function applyTheme() {
    document.documentElement.setAttribute("data-theme", state.theme);
    $("pw-theme-toggle").textContent = `${t("theme.prefix")}: ${t(`theme.${state.theme}`)}`;
  }

  $("pw-lang-toggle").addEventListener("click", () => {
    state.lang = state.lang === "en" ? "pt-BR" : "en";
    localStorage.setItem("hk_console_lang", state.lang);
    applyI18n();
  });

  $("pw-theme-toggle").addEventListener("click", () => {
    state.theme = state.theme === "auto" ? "dark" : state.theme === "dark" ? "light" : "auto";
    localStorage.setItem("hk_console_theme", state.theme);
    applyTheme();
  });

  applyTheme();
  applyI18n();

  if (PAGE === "forgot") {
    const form = $("forgot-form");
    const errBox = $("forgot-error");
    const resBox = $("forgot-result");
    const submitBtn = $("forgot-submit");

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      errBox.hidden = true;
      resBox.hidden = true;
      submitBtn.disabled = true;
      try {
        const res = await fetch("/auth/password/forgot", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({ email: $("forgot-email").value.trim() }),
        });
        const text = await res.text();
        let data = null;
        try { data = text ? JSON.parse(text) : null; } catch (_) {}
        if (!res.ok) {
          throw new Error((data && (data.error || data.message)) || `HTTP ${res.status}`);
        }
        resBox.textContent = t("forgot.sent");
        resBox.hidden = false;
        form.hidden = true;
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      } finally {
        submitBtn.disabled = false;
      }
    });
  }

  if (PAGE === "reset") {
    const form = $("reset-form");
    const errBox = $("reset-error");
    const okBox = $("reset-success");
    const submitBtn = $("reset-submit");

    window.addEventListener("pagehide", () => {
      resetToken = null;
      $("reset-password").value = "";
      $("reset-confirm").value = "";
    });

    if (!resetToken) {
      errBox.textContent = t("reset.missing_token");
      errBox.hidden = false;
      form.hidden = true;
      return;
    }

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      errBox.hidden = true;
      okBox.hidden = true;
      const pw = $("reset-password").value;
      const confirmPw = $("reset-confirm").value;
      if (pw !== confirmPw) {
        errBox.textContent = t("reset.mismatch");
        errBox.hidden = false;
        return;
      }
      submitBtn.disabled = true;
      try {
        const res = await fetch("/auth/password/reset", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({ token: resetToken, newPassword: pw }),
        });
        if (!res.ok) {
          const text = await res.text();
          let data = null;
          try { data = text ? JSON.parse(text) : null; } catch (_) {}
          throw new Error((data && (data.error || data.message)) || `HTTP ${res.status}`);
        }
        resetToken = null;
        $("reset-password").value = "";
        $("reset-confirm").value = "";
        okBox.textContent = t("reset.done");
        okBox.hidden = false;
        form.hidden = true;
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      } finally {
        submitBtn.disabled = false;
      }
    });
  }

  if (PAGE === "invite") {
    const errBox = $("invite-error");
    const okBox = $("invite-success");
    const signedInPanel = $("invite-signedin-panel");
    const currentEmailEl = $("invite-current-email");
    const acceptSignedInBtn = $("invite-accept-signedin");
    const signOutBtn = $("invite-signout-btn");
    const pwForm = $("invite-password-form");
    const pwInput = $("invite-password");
    const pwSubmit = $("invite-submit");
    const mfaForm = $("invite-mfa-form");
    const mfaInput = $("invite-mfa-code");
    const mfaSubmit = $("invite-mfa-submit");
    const doneActions = $("invite-done-actions");

    window.addEventListener("pagehide", () => {
      inviteToken = null;
      inviteMfaChallenge = null;
      pwInput.value = "";
      mfaInput.value = "";
    });

    if (!inviteToken) {
      errBox.textContent = t("invite.missing_token");
      errBox.hidden = false;
      return;
    }

    function showDone(meData) {
      inviteToken = null;
      inviteMfaChallenge = null;
      pwInput.value = "";
      mfaInput.value = "";
      signedInPanel.hidden = true;
      pwForm.hidden = true;
      mfaForm.hidden = true;
      errBox.hidden = true;
      const orgName = meData && meData.organization && meData.organization.name;
      okBox.textContent = orgName
        ? t("invite.done_org").replace("{org}", orgName)
        : t("invite.done");
      okBox.hidden = false;
      doneActions.hidden = false;
    }

    async function acceptWithBody(body, triggerBtn) {
      errBox.hidden = true;
      triggerBtn.disabled = true;
      try {
        const res = await fetch(`/invitations/${encodeURIComponent(inviteToken)}/accept`, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify(body || {}),
        });
        const text = await res.text();
        let data = null;
        try { data = text ? JSON.parse(text) : null; } catch (_) {}
        if (res.status === 202 && data && data.mfaRequired && data.challengeToken) {
          inviteToken = null;
          inviteMfaChallenge = data.challengeToken;
          signedInPanel.hidden = true;
          pwForm.hidden = true;
          mfaForm.hidden = false;
          mfaInput.focus();
          return;
        }
        if (!res.ok) {
          if (res.status === 403 && data && data.code === "sign_in_again") {
            throw new Error(t("invite.sign_in_again"));
          }
          throw new Error((data && (data.error || data.message)) || `HTTP ${res.status}`);
        }
        showDone(data);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      } finally {
        pwInput.value = "";
        triggerBtn.disabled = false;
      }
    }

    acceptSignedInBtn.addEventListener("click", () => acceptWithBody({}, acceptSignedInBtn));

    signOutBtn.addEventListener("click", async () => {
      signOutBtn.disabled = true;
      try {
        await fetch("/auth/logout", { method: "POST", credentials: "same-origin" }).catch(() => null);
        errBox.hidden = true;
        signedInPanel.hidden = true;
        pwForm.hidden = false;
        pwInput.focus();
      } finally {
        signOutBtn.disabled = false;
      }
    });

    pwForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      await acceptWithBody({ password: pwInput.value }, pwSubmit);
    });

    mfaForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      errBox.hidden = true;
      mfaSubmit.disabled = true;
      try {
        const res = await fetch("/auth/mfa/verify", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({
            challengeToken: inviteMfaChallenge,
            code: mfaInput.value.trim(),
          }),
        });
        const text = await res.text();
        let data = null;
        try { data = text ? JSON.parse(text) : null; } catch (_) {}
        if (!res.ok) {
          throw new Error((data && (data.error || data.message)) || `HTTP ${res.status}`);
        }
        showDone(data);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      } finally {
        mfaInput.value = "";
        mfaSubmit.disabled = false;
      }
    });

    (async () => {
      try {
        const res = await fetch("/auth/me", {
          credentials: "same-origin",
          headers: { Accept: "application/json" },
        });
        if (res.ok) {
          const me = await res.json();
          if (me && me.user && me.user.email) {
            currentEmailEl.textContent = me.user.email;
            signedInPanel.hidden = false;
            return;
          }
        }
      } catch (_) {}
      pwForm.hidden = false;
      pwInput.focus();
    })();
  }
})();
