/**
 * A React hook wrapping the same vanilla PKCE flow as ../spa-vanilla-pkce:
 * the browser generates verifier/challenge/state, redirects to Ultidem, and
 * on return POSTs the code to the local relay (/token), which adds the
 * client secret server-side (Ultidem's token endpoint only accepts
 * confidential clients — the backend-for-frontend pattern).
 */
import { useCallback, useEffect, useRef, useState } from "react";

const b64url = (bytes) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const randomString = () => b64url(crypto.getRandomValues(new Uint8Array(32)));

const s256 = async (text) =>
  b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));

const decodeJwtPayload = (jwt) =>
  JSON.parse(new TextDecoder().decode(
    Uint8Array.from(atob(jwt.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")),
      (c) => c.charCodeAt(0))));

// The `name` claim is optional — compose it from given/family when absent.
export const displayName = (claims) =>
  claims.name ||
  [claims.given_name, claims.family_name].filter(Boolean).join(" ") ||
  "(no name shared)";

export function useUltidemAuth() {
  const [session, setSession] = useState(() =>
    JSON.parse(sessionStorage.getItem("session") ?? "null"));
  const [error, setError] = useState(null);
  // The provider's origin, for the button's Inline mode (one-signin-inline.js).
  const [issuerOrigin, setIssuerOrigin] = useState(null);
  useEffect(() => {
    fetch("/config")
      .then((res) => res.json())
      .then(({ issuer_origin }) => setIssuerOrigin(issuer_origin))
      .catch(() => {});
  }, []);

  // Runs on /login: the button's handoff (or its Inline frame) has already
  // played on the home page, so this only builds the request and goes.
  const login = useCallback(async () => {
    const { authorization_endpoint, client_id } =
      await (await fetch("/config")).json();
    const verifier = randomString();
    const state = randomString();
    // The nonce binds the ID token to this request; the backend checks it.
    const nonce = randomString();
    sessionStorage.setItem("pkce_verifier", verifier);
    sessionStorage.setItem("oauth_state", state);
    sessionStorage.setItem("oauth_nonce", nonce);
    const params = new URLSearchParams({
      response_type: "code",
      client_id,
      redirect_uri: `${location.origin}/callback`,
      scope: "openid profile email",
      state,
      nonce,
      code_challenge: await s256(verifier),
      code_challenge_method: "S256",
    });
    location.assign(`${authorization_endpoint}?${params}`);
  }, []);

  const logout = useCallback(() => {
    // Clear the relay's pending nonce and drop local claims even if offline.
    void fetch("/logout", { method: "POST" }).catch(() => {});
    sessionStorage.removeItem("session");
    setSession(null);
  }, []);

  // /login is the button's link, in this tab or in its Inline frame: start
  // the sign-in. (Once, though StrictMode runs effects twice in development.)
  const started = useRef(false);
  useEffect(() => {
    if (location.pathname !== "/login" || started.current) return;
    started.current = true;
    login().catch(() => setError("Please try again."));
  }, [login]);

  // Handle the /callback redirect once on mount.
  useEffect(() => {
    if (location.pathname !== "/callback") return;
    (async () => {
      const params = new URLSearchParams(location.search);
      if (params.get("error")) {
        throw new Error("Sign-in failed");
      }
      if (!params.get("state") || params.get("state") !== sessionStorage.getItem("oauth_state")) {
        throw new Error("state mismatch — possible CSRF, aborting");
      }
      const response = await fetch("/token", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          code: params.get("code"),
          code_verifier: sessionStorage.getItem("pkce_verifier"),
          nonce: sessionStorage.getItem("oauth_nonce"),
          redirect_uri: `${location.origin}/callback`,
        }),
      });
      if (!response.ok) throw new Error("Sign-in failed");
      const { id_token, userinfo } = await response.json();
      sessionStorage.removeItem("pkce_verifier");
      sessionStorage.removeItem("oauth_state");
      sessionStorage.removeItem("oauth_nonce");
      const idClaims = decodeJwtPayload(id_token);
      const next = { idClaims, userinfo };
      sessionStorage.setItem("session", JSON.stringify(next));

      // An email claim is only ever released from a valid email-fact proof,
      // so its presence is the verification; there is no email_verified flag.
      console.log("================ Sign in with One ================");
      console.log("sub         :", idClaims.sub);
      if (sessionStorage.getItem("DEBUG_CLAIMS") === "1") console.log(idClaims, userinfo);

      history.replaceState(null, "", "/");
      setSession(next);
    })().catch(() => setError("Please try again."));
  }, []);

  return { session, error, login, logout, issuerOrigin };
}
