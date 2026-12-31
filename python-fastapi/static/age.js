// Only the server evaluates evidence. This page sends the choice once, at request time.
(() => {
  const ORIGIN = window.location.origin;

  const requestId = () => "ultidem-" + (crypto.randomUUID?.() ?? crypto.getRandomValues(new Uint32Array(4)).join("-"));

  // Only display our own copy. Neither the extension nor the server supplies UI text.
  const failureMessage = (code) => {
    switch (code) {
      case "SUBJECT_NOT_SIGNED_IN_USER":
        return "That approval came from a different One ID than the one you signed in with. Switch back to that One ID, or sign out and sign in with this one.";
      case "ULTIDEM_NO_EXTENSION": {
        const local = ["localhost", "127.0.0.1"].includes(window.location.hostname);
        return "The One extension did not answer. Check that it is installed and unlocked." +
          (local ? " In the extension, turn on Settings → Advanced → Allow localhost pages, then reload this page." : "");
      }
      case "DECLINED":
      case "USER_DECLINED":
      case "USER_REJECTED":
      case "USER_CANCELLED":
        return "You declined the verification request. You can try again when you're ready.";
      case "NONCE_UNKNOWN_OR_REPLAYED":
      case "NONCE_REPLAYED":
      case "REQUEST_EXPIRED":
      case "TIMESTAMP_OUT_OF_WINDOW":
        return "This verification request expired or was already used. Please try again.";
      case "no_checks_available":
        return "The selected checks are unavailable. Try a different selection.";
      case "client_binding_unavailable":
      case "fact_definitions_unavailable":
      case "ISSUER_KEYS_UNAVAILABLE":
      case "ENGINE_UNAVAILABLE":
      case "SERVICE_UNAVAILABLE":
        return "The verification service is unavailable. Please try again later.";
      default:
        return "Verification failed";
    }
  };

  const failure = (code) => Object.assign(new Error("Verification failed"), { code });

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
        if (d.type === request.type) return; // our own postMessage echo
        if (d.requestId !== request.requestId) return;
        cleanup();
        if (d.type === "ULTIDEM_ERROR") reject(failure(d.payload?.code));
        else resolve(d);
      };
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          cleanup();
          reject(failure("ULTIDEM_NO_EXTENSION"));
        }, timeoutMs);
      }
      window.addEventListener("message", onMessage);
      window.postMessage(request, ORIGIN);
    });

  const postJson = async (url, body) => {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    }).catch(() => { throw failure("SERVICE_UNAVAILABLE"); });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) throw failure("REQUEST_EXPIRED");
    if (!res.ok) throw failure(data?.reason ?? data?.error ?? (res.status === 503 ? "SERVICE_UNAVAILABLE" : undefined));
    return data;
  };

  window.oneVerificationTools = { requestExtension, requestId, failure, failureMessage, postJson };

  class AgeCheck extends HTMLElement {
    connectedCallback() {
      if (this.childElementCount) return;
      this.style.display = "block";
      this.innerHTML = `
        <section class="card stack" aria-label="Age check">
          <h2>Age check</h2>
          <p>Check that you are over 18</p>
          <label><input type="checkbox" autocomplete="off" aria-describedby="age-guidance">
            Also accept weaker checks: an age estimate or a physical driving licence</label>
          <p class="hint" id="age-guidance">A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off.</p>
          <p>Use the One app on your phone or the extension with OpenID Connect, or ask the extension directly.</p>
          <div class="actions">
            <button type="button" class="btn">Check with One</button>
            <button type="button" class="btn btn-secondary">Check with the One extension</button>
          </div>
          <p role="status"></p>
        </section>`;
      const option = this.querySelector("input");
      const [redirect, direct] = this.querySelectorAll("button");
      const status = this.querySelector("[role=status]");
      const show = ({ proof, reason }) => {
        let message = "";
        if (reason === "NOT_PROVEN" || reason === "NOT_PROVEN_OPTIONAL") {
          message = "not proven. Not proven means the proof was too weak or missing. If it was missing, this site cannot tell why.";
          if (reason === "NOT_PROVEN") message += " If you have an age estimate or a scanned driving licence, turn on “Also accept weaker checks” and try again.";
        } else if (reason) message = failureMessage(reason);
        status.textContent = [message, proof && "Over 18" + proof.evidence].filter(Boolean).join(" ");
        clearTimeout(this.refresh);
        if (proof) this.refresh = setTimeout(load, Math.max(1000, proof.exp * 1000 - Date.now()));
      };
      const load = async () => {
        try {
          const res = await fetch("/age/result", { cache: "no-store" });
          if (res.ok) show(await res.json());
          else status.textContent = "";
        } catch { status.textContent = failureMessage("SERVICE_UNAVAILABLE"); }
      };
      load();
      redirect.onclick = () => location.assign(option.checked ? "/age?allowLowAge=1" : "/age");
      direct.onclick = async () => {
        direct.disabled = true;
        const allowLowAge = option.checked;
        try {
          status.textContent = "Checking for the One extension…";
          await requestExtension({ type: "ULTIDEM_EXTENSION_GET_INFO", requestId: requestId(), payload: {} }, 1800);
          const { request, reason } = await postJson("/age/request", { allowLowAge });
          if (!request) throw failure(reason);
          status.textContent = "Waiting for your approval in the extension…";
          const response = await requestExtension({
            type: "ULTIDEM_CREDENTIAL_PRESENT", requestId: requestId(), payload: { request },
          }, 0);
          if (response.type !== "ULTIDEM_CREDENTIAL_PRESENTED" || !response.payload?.presentation) throw failure();
          show(await postJson("/age/verify", { nonce: request.nonce, presentation: response.payload.presentation }));
        } catch (error) {
          status.textContent = failureMessage(error?.code);
        } finally {
          direct.disabled = false;
        }
      };
    }

    disconnectedCallback() { clearTimeout(this.refresh); }
  }
  customElements.define("one-age", AgeCheck);
})();
