(function () {
  var form = document.getElementById("kc-action-form");
  var holder = document.getElementById("webauthn-options");
  var statusEl = document.getElementById("webauthn-status");
  var submitBtn = document.getElementById("kc-submit");
  if (!form || !holder) { return; }

  function b64uToBytes(s) {
    var pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
    var bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out;
  }

  function bytesToB64u(buf) {
    var bytes = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) { bin += String.fromCharCode(bytes[i]); }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function showStatus(msg, isError) {
    if (!statusEl) { return; }
    statusEl.textContent = msg;
    statusEl.className = isError ? "ws-alert" : "ws-status";
    statusEl.hidden = false;
  }

  var rawOptions = holder.getAttribute("data-options") || "{}";
  var msgPrompt = holder.getAttribute("data-msg-prompt") || "";
  var msgUnsupported = holder.getAttribute("data-msg-unsupported") || "";
  var msgFailed = holder.getAttribute("data-msg-failed") || "";
  var busy = false;

  form.addEventListener("submit", function (event) {
    if (event.submitter && event.submitter.id === "cancel-aia") { return; }
    var credField = document.getElementById("credential-id");
    if (credField && credField.value) { return; }
    event.preventDefault();
    if (busy) { return; }
    if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.create) {
      showStatus(msgUnsupported, true);
      return;
    }
    var publicKey;
    try {
      publicKey = JSON.parse(rawOptions);
      publicKey.challenge = b64uToBytes(publicKey.challenge);
      if (publicKey.user && typeof publicKey.user.id === "string") {
        publicKey.user.id = b64uToBytes(publicKey.user.id);
      }
      if (Array.isArray(publicKey.excludeCredentials)) {
        publicKey.excludeCredentials = publicKey.excludeCredentials.map(function (item) {
          return Object.assign({}, item, {
            id: typeof item.id === "string" ? b64uToBytes(item.id) : item.id
          });
        });
      }
    } catch (_) {
      showStatus(msgFailed, true);
      return;
    }

    busy = true;
    if (submitBtn) { submitBtn.disabled = true; }
    showStatus(msgPrompt, false);

    navigator.credentials.create({ publicKey: publicKey }).then(function (cred) {
      if (!cred || !cred.response) {
        throw new Error("empty credential");
      }
      document.getElementById("credential-id").value = bytesToB64u(cred.rawId);
      document.getElementById("client-data-json").value = bytesToB64u(cred.response.clientDataJSON);
      document.getElementById("attestation-object").value = bytesToB64u(cred.response.attestationObject);
      var transports = typeof cred.response.getTransports === "function" ? cred.response.getTransports() : [];
      document.getElementById("transports").value = Array.isArray(transports) ? transports.join(",") : "";
      form.submit();
    }).catch(function () {
      busy = false;
      if (submitBtn) { submitBtn.disabled = false; }
      showStatus(msgFailed, true);
    });
  });
})();
