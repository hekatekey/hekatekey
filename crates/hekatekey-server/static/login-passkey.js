(() => {
  const holder = document.getElementById("webauthn-options");
  const form = document.getElementById("passkey-login-form");
  const button = document.getElementById("login-webauthn-submit");
  if (!holder || !form || !button || !window.PublicKeyCredential) return;
  const bytes = (text) => {
    const base64 = text.replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  };
  const text = (buffer) => {
    const view = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < view.length; i += 0x8000) {
      binary += String.fromCharCode.apply(null, view.subarray(i, i + 0x8000));
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const fill = (id, value) => {
    const el = document.getElementById(id);
    if (el) el.value = value;
  };
  let ready = false;
  form.addEventListener("submit", async (event) => {
    if (ready) return;
    event.preventDefault();
    const rememberBox = document.getElementById("remember-me");
    if (rememberBox) {
      fill("passkey-remember-me", rememberBox.checked ? "on" : "");
    }
    try {
      const options = JSON.parse(holder.dataset.options);
      const publicKey = options.publicKey || options;
      publicKey.challenge = bytes(publicKey.challenge);
      (publicKey.allowCredentials || []).forEach((known) => { known.id = bytes(known.id); });
      const made = await navigator.credentials.get({ publicKey });
      fill("credential-id", made.id);
      fill("client-data-json", text(made.response.clientDataJSON));
      fill("authenticator-data", text(made.response.authenticatorData));
      fill("signature", text(made.response.signature));
      fill("user-handle", made.response.userHandle ? text(made.response.userHandle) : "");
      fill("method", "webauthn");
    } catch (_) {
      fill("method", "webauthn");
    }
    ready = true;
    form.submit();
  });
})();
