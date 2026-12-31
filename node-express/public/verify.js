/*
 * Verification checks, browser side (see server.js, "Verification checks").
 *
 * Same handshake as the direct sign-in (extension-signin.js): the SERVER
 * mints a presentation request for the checks ticked here, the One
 * extension shows the user one consent row per check and answers with
 * zero-knowledge proofs, and the SERVER verifies them offline. This page
 * decides nothing — which checks passed is read off the verified proofs by
 * the server, from its own copy of the request.
 */
(() => {
  const { requestExtension, requestId, failure, failureMessage, postJson } = window.oneVerificationTools;

  const run = async (checks, allowLowAge, setStatus) => {
    setStatus("Checking for the One extension…");
    await requestExtension(
      { type: "ULTIDEM_EXTENSION_GET_INFO", requestId: requestId(), payload: {} },
      1800,
    );

    setStatus("Fetching a presentation request…");
    const { request, unavailable } = await postJson("/verify/request", { checks, allowLowAge });

    setStatus("Waiting for your approval in the extension…");
    const response = await requestExtension(
      { type: "ULTIDEM_CREDENTIAL_PRESENT", requestId: requestId(), payload: { request } },
      0, // no timeout — the user is deciding
    );
    if (response.type !== "ULTIDEM_CREDENTIAL_PRESENTED" || !response.payload?.presentation) {
      throw new Error("No presentation was produced.");
    }

    setStatus("Verifying the proofs…");
    const verdict = await postJson("/verify/submit", {
      nonce: request.nonce,
      presentation: response.payload.presentation,
    });
    if (!verdict.verified) throw failure(verdict.reason);
    return {
      ...verdict,
      unavailable: unavailable || [],
      exchange: { request, presentation: response.payload.presentation },
    };
  };

  const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };

  // The three messages behind a check, each as the JSON that actually moved.
  const packet = (title, explanation, value) => {
    const details = el("details", "packet");
    details.appendChild(el("summary", "", title));
    details.appendChild(el("p", "hint", explanation));
    details.appendChild(el("pre", "", JSON.stringify(value, null, 2)));
    return details;
  };

  const renderExchange = (v) => {
    const section = el("div", "exchange");
    section.appendChild(el("span", "field-label", "What was exchanged"));
    section.appendChild(packet(
      "1. Presentation request — this server → extension",
      "The server saves a request with a single-use nonce. A fact ID identifies a signed layout. Each slot, such as v1, names a field in that layout. The server verifies the proof against its saved request.",
      v.exchange.request,
    ));
    section.appendChild(packet(
      "2. Presentation — extension → this server",
      "What the extension answered: the app-specific pseudonym (sub), a timestamp, and one zero-knowledge proof per credential. Each proof is bound to this origin, the nonce and the request, and discloses the requested slots and mandatory fields such as expiry. The identity proof is always included.",
      v.exchange.presentation,
    ));
    section.appendChild(packet(
      "3. Verification result — what this server concluded",
      "Every proof checked offline against the issuers' published keys. Slots are mapped back to the definition's names; omitted lists requested facts with no proof (declined, not held or not established — indistinguishable by design).",
      v.verification,
    ));
    return section;
  };

  const render = (container, v) => {
    const frag = document.createDocumentFragment();

    const list = el("ul", "check-list");
    for (const check of v.checks) {
      const ok = check.status === "verified";
      const li = el("li");
      const label = el("span", "", check.label + (check.evidence || ""));
      const values = Object.values(check.disclosed || {}).filter((value) => typeof value === "string");
      if (values.length > 0) label.append(" ", el("span", "value", values.join(" ")));
      li.append(
        label,
        ok
          ? el("span", "badge ok", "Verified")
          : el("span", "badge", "not proven"),
      );
      list.appendChild(li);
    }
    for (const id of v.unavailable) {
      const li = el("li");
      li.append(el("span", "", id), el("span", "badge warn", "not offered by any issuer"));
      list.appendChild(li);
    }
    frag.appendChild(list);

    const proven = v.checks.filter((c) => c.status === "verified");
    if (proven.length < v.checks.length) {
      frag.appendChild(el("p", "hint",
        "Not proven means the proof was too weak or missing. If it was missing, this site cannot tell why."));
    }

    for (const hint of new Set(v.checks.map(c => c.hint).filter(Boolean))) {
      frag.appendChild(el("p", "hint", hint));
    }

    if (v.nameMatchesProfile !== null) {
      frag.appendChild(el("p", v.nameMatchesProfile ? "notice ok" : "notice warn", v.nameMatchesProfile
        ? "The document name matches the name on your profile."
        : "The document name differs from your profile name (documents fold accents and may order names differently)."));
    }

    // A strong recorded age proof opens the matching area; link straight to it.
    const age = v.recorded && proven.find((c) => ["substantial", "high"].includes(c.level) && /^age\d+$/.test(c.id));
    if (age) {
      const actions = el("div", "actions");
      const a = el("a", "btn btn-secondary", "Open the " + age.label.toLowerCase() + " area");
      a.href = "/restricted/" + age.id.slice(3);
      actions.appendChild(a);
      frag.appendChild(actions);
    }

    if (proven.length > 0) {
      const allProven = proven.length === v.checks.length && v.unavailable.length === 0;
      const message = proven.some(c => c.keptStronger)
        ? "Your account kept the stronger proof already on file."
        : allProven ? "Saved to your account." : "Proven checks were saved to your account.";
      frag.appendChild(el("p", v.recorded ? "notice ok" : "notice warn",
        v.recorded ? message : "Verified, but not saved — you're not signed in."));
    }

    frag.appendChild(renderExchange(v));

    container.replaceChildren(frag);
  };

  const selectedChecks = () =>
    [...document.querySelectorAll('input[name="check"]:checked, input[name="age"]:checked, input[name="document"]:checked')]
      .map((el) => el.value)
      .filter(Boolean);

  const init = () => {
    if (document.oneVerification) return;
    document.oneVerification = true;
    // Over OpenID Connect: the server builds the authorization request.
    const lowAge = document.getElementById("allow-low-age");
    const oidc = document.getElementById("verify-oidc");
    oidc?.addEventListener("click", () => {
      const checks = selectedChecks();
      if (checks.length === 0) {
        document.getElementById("verify-status").textContent = "Tick at least one check.";
        return;
      }
      const query = new URLSearchParams(checks.map((check) => ["check", check]));
      if (lowAge.checked) query.set("allowLowAge", "1");
      window.location.assign("/verify/oidc?" + query.toString());
    });

    const button = document.getElementById("verify-run");
    if (!button) return;
    const status = document.getElementById("verify-status");
    if (status.dataset?.error) status.textContent = failureMessage(status.dataset.error);
    const result = document.getElementById("verify-result");
    const setStatus = (text) => { status.textContent = text; };

    button.addEventListener("click", async () => {
      const checks = selectedChecks();
      if (checks.length === 0) {
        setStatus("Tick at least one check.");
        return;
      }
      button.disabled = true;
      result.replaceChildren();
      try {
        const v = await run(checks, lowAge.checked, setStatus);
        setStatus("");
        render(result, v);
      } catch (error) {
        setStatus("");
        result.replaceChildren(el("p", "notice err", failureMessage(error?.code)));
      } finally {
        button.disabled = false;
      }
    });
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else {
    init();
  }
})();
