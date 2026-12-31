/**
 * Direct sign-in uses the same issuer and client ID as the OAuth redirect,
 * so both return the same subject for a One ID. Each proof is bound to the
 * page origin, the saved request and its single-use nonce. A disclosed
 * email can still link accounts across apps.
 *
 * A disclosed `email` is verified by construction: it only exists as a
 * message inside an `email` fact credential Ultidem's email issuer signed
 * after the user proved ownership, and the proof is what carries it here.
 * There is no `email_verified` flag — a valid proof is the verification.
 *
 * This page never verifies anything. It ferries the request from the relay
 * to the extension and the presentation back; the relay verifies OFFLINE with
 * @ultidem/sdk.
 */
import { useCallback, useEffect, useState } from "react";

export const requestId = () => "ultidem-" + crypto.randomUUID();

/**
 * Post one request to the extension content script and await the matching
 * response. timeoutMs 0 disables the timeout (used while the user decides
 * in the extension's consent prompt).
 */
export const requestExtension = (request, timeoutMs) =>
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
      // postMessage to our own window echoes the request back; a response
      // never shares the request's type, so drop the echo.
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
    window.postMessage(request, window.location.origin);
  });

/**
 * Probe for the extension's content-script bridge. Resolves true if it
 * answers, false on timeout — never rejects. The direct sign-in builds proofs
 * from credentials that live only in the extension, so a browser without it
 * simply can't use this path (the OAuth redirect can).
 */
export const probeExtension = (timeoutMs) =>
  requestExtension(
    { type: "ULTIDEM_EXTENSION_GET_INFO", requestId: requestId(), payload: {} },
    timeoutMs
  ).then(() => true).catch(() => false);

/** Where to send someone who doesn't have the extension yet. */
export const GET_EXTENSION_URL = "https://one.ultidem.com/get";

/**
 * Tri-state presence of the extension's content-script bridge:
 * Recheck on return to the tab so the install help goes away as soon
 * as the extension responds.
 */
export function useExtensionPresence(timeoutMs = 1800) {
  const [presence, setPresence] = useState("probing");

  const recheck = useCallback(async () => {
    setPresence("probing");
    const present = await probeExtension(timeoutMs);
    setPresence(present ? "present" : "absent");
    return present;
  }, [timeoutMs]);

  useEffect(() => {
    let active = true;
    const run = () =>
      probeExtension(timeoutMs).then((present) => {
        if (active) setPresence(present ? "present" : "absent");
      });
    run();
    // Cheap re-probe on return-to-tab; the probe is a postMessage round trip.
    const onFocus = () => { if (!document.hidden) run(); };
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onFocus);
    return () => {
      active = false;
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onFocus);
    };
  }, [timeoutMs]);

  return { presence, recheck, setPresence };
}

// Distinguishes "no holder in this browser" from a real failure, so the UI
// can guide instead of alarm.
export const NO_EXTENSION = "ULTIDEM_NO_EXTENSION";
export const noExtensionError = () => Object.assign(new Error(NO_EXTENSION), { code: NO_EXTENSION });

const postJson = async (url, body) => {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error_description || data.error || `${url} failed with HTTP ${res.status}`);
  }
  return data;
};

/**
 * Hook form of the handshake. `signIn()` fetches a server-minted request from
 * /signin/request, drives the extension, posts the presentation to
 * /signin/verify, and resolves with `{ sub, email, credentials, omitted,
 * requested }`. `status`/`result`/`error` track the in-flight state for
 * rendering, mirroring useUltidemAuth's shape, and `presence` controls the install help.
 */
export function useExtensionSignIn() {
  const [status, setStatus] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const { presence, recheck, setPresence } = useExtensionPresence();

  /**
   * @param {{identityOnly?: boolean}} [options] `identityOnly: true` asks the
   *   relay for a request with no credentials beyond identity: the
   *   presentation then carries the pseudonym and nothing else. Useful for
   *   comparing what each shape actually releases.
   */
  const signIn = useCallback(async (options) => {
    const identityOnly = options?.identityOnly === true;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setStatus("Checking for the One extension…");
      if (!(await probeExtension(1800))) {
        throw noExtensionError();
      }

      setPresence("present");

      // The RELAY mints the request. Its nonce is single-use and its hash is
      // bound into every proof, so only a presentation made for this exact
      // request — and this origin — will verify.
      setStatus("Fetching a presentation request…");
      const { request } = await postJson("/signin/request", { identityOnly });
      if (!request || !request.nonce) throw new Error("Could not obtain a presentation request.");

      setStatus("Waiting for your approval in the extension…");
      // The extension refuses a request whose `origin` is not the page origin
      // it verified itself, before showing any consent.
      const response = await requestExtension({
        type: "ULTIDEM_CREDENTIAL_PRESENT",
        requestId: requestId(),
        payload: { request },
      }, 0 /* no timeout — the user is deciding */);

      if (response.type === "ULTIDEM_ERROR") {
        throw new Error(response.payload.message || response.payload.code || "Extension error");
      }
      if (response.type !== "ULTIDEM_CREDENTIAL_PRESENTED") {
        throw new Error("Unexpected extension response: " + response.type);
      }
      if (!response.payload || !response.payload.presentation) {
        throw new Error("No presentation was produced.");
      }

      // Verify on the relay, offline. Until the proofs have been checked under
      // the issuer keys, this is just bytes; never trust it in the page.
      setStatus("Verifying the presentation…");
      const verdict = await postJson("/signin/verify", {
        nonce: request.nonce,
        presentation: response.payload.presentation,
      });
      if (!verdict.verified) {
        throw new Error("The presentation was rejected: " + (verdict.reason || "unknown"));
      }
      setStatus("");
      setResult({ ...verdict, identityOnly });
      return verdict;
    } catch (err) {
      setStatus("");
      if (err && err.code === NO_EXTENSION) {
        setPresence("absent");
      } else {
        setError("Please try again.");
      }
    } finally {
      setBusy(false);
    }
  }, [setPresence]);

  return { signIn, status, result, error, busy, presence, recheck };
}
