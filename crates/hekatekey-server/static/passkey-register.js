(() => {
  const holder = document.getElementById("webauthn-options");
  const form = holder && holder.closest("form");
  if (!form || !window.PublicKeyCredential) return;
  const bytes = (text) => {
    const base64 = text.replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  };
  const text = (buffer) => {
    const view = new Uint8Array(buffer);
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < view.length; i += chunk) {
      binary += String.fromCharCode.apply(null, view.subarray(i, i + chunk));
    }
    return btoa(binary)
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const fill = (id, value) => { document.getElementById(id).value = value; };
  let ready = false;
  form.addEventListener("submit", async (event) => {
    if (ready || (event.submitter && event.submitter.name === "cancel-aia")) return;
    event.preventDefault();
    try {
      const options = JSON.parse(holder.dataset.options);
      const publicKey = options.publicKey || options;
      publicKey.challenge = bytes(publicKey.challenge);
      publicKey.user.id = bytes(publicKey.user.id);
      (publicKey.excludeCredentials || []).forEach((known) => { known.id = bytes(known.id); });
      const made = await navigator.credentials.create({ publicKey });
      fill("credential-id", made.id);
      fill("client-data-json", text(made.response.clientDataJSON));
      fill("attestation-object", text(made.response.attestationObject));
      const transports = made.response.getTransports ? made.response.getTransports() : [];
      fill("transports", transports.join(","));
    } catch (_) {
      // Sent without an answer: the server shows the error and a new challenge.
    }
    ready = true;
    form.submit();
  });
})();
