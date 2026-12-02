// Passkeys for Laravel for Rust: Passkeys.login(), Passkeys.autofill() and Passkeys.register().
(function () {
  const script = document.currentScript;
  const base = script ? new URL(".", script.src).pathname.replace(/\/$/, "") : "/passkeys";

  function bytes(text) {
    const base64 = text.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "===".slice((base64.length + 3) % 4);
    return Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
  }

  function text(buffer) {
    let binary = "";
    for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function headers() {
    const result = { "Content-Type": "application/json", Accept: "application/json" };
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) result["X-CSRF-TOKEN"] = meta.content;
    const cookie = document.cookie.split("; ").find((pair) => pair.startsWith("XSRF-TOKEN="));
    if (cookie) result["X-XSRF-TOKEN"] = decodeURIComponent(cookie.slice(11));
    return result;
  }

  async function post(path, body) {
    const response = await fetch(base + path, {
      method: "POST",
      credentials: "same-origin",
      headers: headers(),
      body: JSON.stringify(body || {}),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.message || "The passkey request failed.");
    return data;
  }

  function creationOptions(options) {
    if (PublicKeyCredential.parseCreationOptionsFromJSON) {
      return PublicKeyCredential.parseCreationOptionsFromJSON(options);
    }
    return {
      ...options,
      challenge: bytes(options.challenge),
      user: { ...options.user, id: bytes(options.user.id) },
      excludeCredentials: (options.excludeCredentials || []).map((item) => ({ ...item, id: bytes(item.id) })),
    };
  }

  function requestOptions(options) {
    if (PublicKeyCredential.parseRequestOptionsFromJSON) {
      return PublicKeyCredential.parseRequestOptionsFromJSON(options);
    }
    return {
      ...options,
      challenge: bytes(options.challenge),
      allowCredentials: (options.allowCredentials || []).map((item) => ({ ...item, id: bytes(item.id) })),
    };
  }

  function json(credential) {
    if (credential.toJSON) return credential.toJSON();
    const response = credential.response;
    const result = { id: credential.id, rawId: text(credential.rawId), type: credential.type, response: {} };
    for (const key of ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"]) {
      if (response[key]) result.response[key] = text(response[key]);
    }
    result.clientExtensionResults = credential.getClientExtensionResults();
    return result;
  }

  // A page on this site, or "/" when the server names anywhere else.
  function sameOrigin(target) {
    if (typeof target !== "string") return "/";
    try {
      const url = new URL(target, window.location.href);
      if (url.origin === window.location.origin && (url.protocol === "https:" || url.protocol === "http:")) {
        return url.href;
      }
    } catch (error) {}
    return "/";
  }

  async function login(options) {
    options = options || {};
    const challenge = await post("/login/options", { autofill: !!options.autofill });
    const credential = await navigator.credentials.get({
      publicKey: requestOptions(challenge.publicKey),
      ...(options.autofill ? { mediation: "conditional" } : {}),
    });
    const result = await post("/login", { credential: json(credential), remember: !!options.remember });
    if (options.redirect !== false) window.location.assign(sameOrigin(result.redirect));
    return result;
  }

  async function autofill(options) {
    if (!window.PublicKeyCredential || !PublicKeyCredential.isConditionalMediationAvailable) return;
    if (!(await PublicKeyCredential.isConditionalMediationAvailable())) return;
    return login({ ...(options || {}), autofill: true });
  }

  async function register(name) {
    const challenge = await post("/register/options");
    const credential = await navigator.credentials.create({ publicKey: creationOptions(challenge.publicKey) });
    return post("", { credential: json(credential), name: name || null });
  }

  window.Passkeys = { supported: !!window.PublicKeyCredential, login, autofill, register };
})();
