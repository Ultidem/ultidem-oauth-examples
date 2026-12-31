/*
 * Direct sign-in, browser side — no redirect.
 *
 * The user proves who they are with credentials held in the One
 * extension, and this app receives the SAME per-app pseudonym `sub` the
 * OAuth redirect produces. No consent screen round-trip, no popup window.
 *
 * WHAT THIS PAGE RECEIVES
 * An anonymous-credential presentation: one zero-knowledge proof per
 * credential the server asked for (plus the mandatory identity proof), each
 * bound to this site's origin, to a server-minted single-use nonce and to the
 * exact request. Each proof is fresh. A disclosed email can link accounts. `sub` is the user's pseudonym for THIS app.
 *
 * A disclosed `email` is verified by construction: it only exists as a
 * message inside an `email` fact credential Ultidem's email issuer signed
 * after the user proved ownership, and the proof is what carries it here.
 * There is no `email_verified` flag — a valid proof is the verification.
 *
 * This page never verifies anything. It ferries the request from the server
 * to the extension and the presentation back; the server verifies OFFLINE
 * with @ultidem/sdk.
 */
(() => {
  const ORIGIN = window.location.origin;
  const REQUEST_TYPE = "ULTIDEM_CREDENTIAL_PRESENT";
  const RESPONSE_TYPE = "ULTIDEM_CREDENTIAL_PRESENTED";

  const requestId = () => "ultidem-" + crypto.randomUUID();

  const requestExtension = (request, timeoutMs) =>
    new Promise((resolve, reject) => {
      let timer = null;
      const cleanup = () => {
        if (timer !== null) clearTimeout(timer);
        window.removeEventListener("message", onMessage);
      };
      const onMessage = (event) => {
        const d = event.data;
        if (event.source !== window || !d || typeof d !== "object") return;
        if (typeof d.type !== "string" || !d.type.startsWith("ULTIDEM_")) return;
        // Our own postMessage echoes back; a response never shares the
        // request's type, so drop the echo.
        if (d.type === request.type) return;
        if (d.requestId !== request.requestId) return;
        cleanup();
        resolve(d);
      };
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          cleanup();
          reject(new Error(
            "The One extension did not respond. Is it installed and unlocked?"));
        }, timeoutMs);
      }
      window.addEventListener("message", onMessage);
      window.postMessage(request, ORIGIN);
    });

  // Distinguishes "no holder in this browser" from a real sign-in failure, so
  // the UI can guide instead of alarm.
  const NO_EXTENSION = "ULTIDEM_NO_EXTENSION";
  const noExtensionError = () => Object.assign(new Error(NO_EXTENSION), { code: NO_EXTENSION });

  const renderNoExtension = (container, oauthSub) => {
    const p = document.createElement("p");
    p.style.color = "#555";
    p.textContent = oauthSub
      ? "This check needs the One browser extension, and it did not answer in this browser. Your sign-in is not affected."
      : "This button needs the One browser extension, and it did not answer in this browser. Install or unlock it and try again, or use the main Sign in with One button, which also works with the One app on your phone.";
    if (window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1") {
      p.textContent += " On localhost, first turn on Settings, Advanced, Allow localhost pages in the extension, then reload this page.";
    }
    container.replaceChildren(p);
  };

  // Probe for the extension's content-script bridge. Resolves true if it
  // answers, false on timeout — never rejects.
  const probeExtension = (timeoutMs) =>
    requestExtension(
      { type: "ULTIDEM_EXTENSION_GET_INFO", requestId: requestId(), payload: {} },
      timeoutMs
    ).then(() => true).catch(() => false);

  const postJson = async (url, body) => {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error_description || data.error || url + " failed with HTTP " + res.status);
    }
    return data;
  };

  const signIn = async (setStatus) => {
    setStatus("Checking for the One extension…");
    if (!(await probeExtension(1800))) {
      throw noExtensionError();
    }

    // The SERVER mints the request. Its nonce is single-use and its hash is
    // bound into every proof, so only a presentation made for this exact
    // request — and this origin — will verify. A page-built request would
    // prove nothing: the point is that the server knows it asked.
    setStatus("Fetching a presentation request…");
    const { request } = await postJson("/signin/request", {});
    if (!request || !request.nonce) throw new Error("Could not obtain a presentation request.");

    setStatus("Waiting for your approval in the extension…");
    // The extension refuses a request whose `origin` is not the page origin
    // it verified itself, before showing any consent — a page cannot ask for a
    // presentation made for someone else's site.
    const response = await requestExtension({
      type: REQUEST_TYPE,
      requestId: requestId(),
      payload: { request },
    }, 0 /* no timeout — the user is deciding */);

    if (response.type === "ULTIDEM_ERROR") {
      throw new Error(response.payload.message || response.payload.code || "Extension error");
    }
    if (response.type !== RESPONSE_TYPE) {
      throw new Error("Unexpected extension response: " + response.type);
    }
    if (!response.payload || !response.payload.presentation) {
      throw new Error("No presentation was produced.");
    }

    // Verify SERVER-side, offline. Until the proofs have been checked under
    // the issuer keys, this is just bytes; never trust it in the page.
    setStatus("Verifying the presentation…");
    const verdict = await postJson("/signin/verify", {
      nonce: request.nonce,
      presentation: response.payload.presentation,
    });
    if (!verdict.verified) {
      throw new Error("The presentation was rejected: " + (verdict.reason || "unknown"));
    }
    return { ...verdict, identityOnly: request.credentials.length === 0 };
  };

  const init = () => {
    if (document.oneExtensionSignIn) return;
    document.oneExtensionSignIn = true;
    const initialResult = document.getElementById("ext-result");
    if (initialResult) {
      probeExtension(1800).then((present) => {
        if (!present) renderNoExtension(initialResult, document.getElementById("ext-signin")?.dataset.oauthSub);
      });
    }

    // Client navigation can replace the button without reloading this script.
    document.addEventListener("click", async (event) => {
      const button = event.target.closest("#ext-signin");
      if (!button || button.disabled) return;
      const status = document.getElementById("ext-status");
      const result = document.getElementById("ext-result");
      const oauthSub = button.dataset.oauthSub || null;
      const setStatus = (text) => { status.textContent = text; };
      button.disabled = true;
      result.replaceChildren();
      try {
        const r = await signIn(setStatus);
        // The server minted a session for this sign-in: go where it says.
        // (A server that only verifies, or a possession proof on a page that
        // is already signed in, sends no redirect and the result renders here.)
        if (r.redirectTo) {
          setStatus("Signed in — taking you to your account…");
          window.location.assign(r.redirectTo);
          return;
        }
        setStatus("");
        renderResult(result, r, oauthSub);
      } catch (e) {
        setStatus("");
        if (e && e.code === NO_EXTENSION) {
          // Not a failure — there's just no holder to prove with here.
          renderNoExtension(result, oauthSub);
        } else {
          const p = document.createElement("p");
          p.style.color = "#b00020";
          p.textContent = "Sign-in failed";
          result.replaceChildren(p);
        }
      } finally {
        button.disabled = false;
      }
    });
  };

  const renderResult = (container, r, oauthSub) => {
    const frag = document.createDocumentFragment();

    const h = document.createElement("h3");
    h.textContent = "Signed in with One in this browser";
    frag.appendChild(h);

    const subLine = document.createElement("p");
    const code = document.createElement("code");
    code.textContent = r.sub;
    subLine.append("sub: ", code);
    frag.appendChild(subLine);

    const verdict = document.createElement("p");
    if (oauthSub) {
      if (oauthSub === r.sub) {
        verdict.style.color = "#0a7d33";
        verdict.textContent =
          "Same sub as your OAuth sign-in — both flows identify this user " +
          "with one per-app pseudonym, and the fresh proof shows the holder " +
          "of that pseudonym is present right now.";
      } else {
        verdict.style.color = "#b00020";
        verdict.textContent =
          "Does not match your OAuth sub (" + oauthSub + "). " +
          "This can happen if the extension holds a different One ID than " +
          "the one used for the OAuth sign-in (e.g. a second, never-linked device).";
      }
    } else {
      verdict.textContent =
        "Sign in to this app with the same One ID using OAuth. " +
        "The ID token should contain the same sub.";
    }
    frag.appendChild(verdict);

    if (r.identityOnly) {
      container.replaceChildren(frag);
      return;
    }

    const shared = document.createElement("p");
    if (r.email) {
      shared.textContent =
        "email: " + r.email + " (verified), disclosed from an email " +
        "credential Ultidem issued after the user proved the address.";
    } else {
      shared.textContent =
        "Email not shared. This example lets you sign in without an email address.";
    }
    frag.appendChild(shared);

    const privacy = document.createElement("p");
    privacy.style.color = "#0a7d33";
    privacy.textContent =
      "Each app gets a different pseudonym. Sign-in itself does not link your accounts, " +
      "but sharing the same email address can.";
    frag.appendChild(privacy);

    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(r.credentials, null, 2);
    const title = document.createElement("h4");
    title.textContent = "Verified credentials (type, disclosed values, expiry)";
    frag.append(title, pre);

    container.replaceChildren(frag);
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else {
    init();
  }
})();
