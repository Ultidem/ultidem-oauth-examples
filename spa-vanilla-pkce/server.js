/**
 * Static file server + token relay for the vanilla-JS PKCE example.
 * Plain node:http — the one dependency is @ultidem/sdk, for the direct
 * sign-in's proof verification.
 *
 * Why a relay? Ultidem's token endpoint only accepts confidential clients
 * (client_secret_basic/post) and sends no CORS headers, so a browser cannot
 * complete the code exchange alone. This is deliberate and matches OAuth 2.1
 * guidance for SPAs: keep the secret in a backend ("backend-for-frontend")
 * and hand the browser only what it needs. The relay is the entire backend:
 *
 *   GET  /config -> { authorization_endpoint, client_id, issuer_origin } for the browser
 *   POST /token  -> { code, code_verifier, redirect_uri }
 *                   -> token exchange (adds client secret) + userinfo fetch
 *                   -> { id_token, userinfo } back to the browser
 *
 * It also serves a SECOND sign-in path: direct browser-extension sign-in
 * (see "extension-signin.js" for the browser half). This relay
 * mints a presentation request with a single-use nonce, the extension answers
 * with an anonymous-credential PRESENTATION — zero-knowledge proofs bound to
 * this origin and that exact request — and this relay verifies it OFFLINE
 * with @ultidem/sdk. The `sub` it yields is the user's client-keyed pseudonym,
 * identical to the OAuth one.
 *
 *   POST /signin/request -> {} -> { request }   (server-minted, single-use)
 *   POST /signin/verify  -> { nonce, presentation } -> { sub, email, credentials, omitted }
 */
import { handleAge, setSession } from "./age-session.js";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { join, extname } from "node:path";
import {
  ClientBindingCache,
  FactCatalog,
  IdTokenVerifier,
  IssuerKeyCache,
  PRESENTATION_BODY_LIMIT_BYTES,
  PresentationRequestStore,
  appOriginOf,
  verifyPresentation,
} from "./ultidem-verify.js";

const issuer = process.env.ULTIDEM_ISSUER_URI ?? "https://oauth.ultidem.com";
const clientId = process.env.ULTIDEM_CLIENT_ID;
const clientSecret = process.env.ULTIDEM_CLIENT_SECRET;
const appBaseUrl = process.env.APP_BASE_URL ?? "http://localhost:4006";
const port = Number(process.env.PORT || new URL(appBaseUrl).port || 4006);

// This app's canonical site origin — must byte-match the page's
// window.location.origin: it must be a client-binding origin, every proof
// is bound to it, and the extension refuses a request for any other origin.
const appOrigin = appOriginOf(appBaseUrl);

// What the direct sign-in asks for beyond the (implicit) identity credential.
// `identity:core` is always proven and never listed. `disclose: []` proves a
// verified email exists without learning it; `maxAgeDays` additionally
// discloses the month the address was verified and bounds its age.
//
// Facts are named by their published definition's `name` and value names;
// `facts.entry(...)` turns that into the wire form (fact IDs + slot names).
const signInCredentials = (facts) => [
  facts.entry("email", ["email"], { maxAgeDays: 365 }),
].filter(Boolean);

// Pending presentation requests (keyed by nonce), the cached issuer keys and
// the cached fact definitions (each checked against its
// id). Every request carries this app's client binding: subjects are keyed on
// the client, and the extension only accepts a client the IdP binds to this
// origin.
const requests = new PresentationRequestStore({
  bindings: new ClientBindingCache({ issuer, clientId, clientSecret }),
});
const issuerKeys = new IssuerKeyCache(issuer);
const factCatalog = new FactCatalog(
  process.env.ULTIDEM_FACTS_URL ?? "https://one.ultidem.com/api/credentials/facts",
);

if (!clientId || !clientSecret) {
  console.error("Set ULTIDEM_CLIENT_ID and ULTIDEM_CLIENT_SECRET (see .env.example).");
  process.exit(1);
}

const response = await fetch(`${issuer}/.well-known/openid-configuration`, {
  signal: AbortSignal.timeout(10_000),
});
if (!response.ok) throw new Error(`Discovery failed (HTTP ${response.status})`);
const discovery = await response.json();
if (discovery.issuer !== issuer) throw new Error("Unexpected discovery issuer");
// The ID token is ML-DSA-87; the relay checks its signature against
// the IdP's JWKS with @ultidem/sdk before anything is logged or handed back.
const idTokens = new IdTokenVerifier({ issuer: discovery.issuer, jwksUri: discovery.jwks_uri });

const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };

async function exchange(body) {
  const tokenResponse = await fetch(discovery.token_endpoint, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization:
        "Basic " +
        Buffer.from(
          `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`,
        ).toString("base64"),
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: body.code,
      code_verifier: body.code_verifier,
      redirect_uri: body.redirect_uri,
    }),
  });
  return tokenResponse.ok ? tokenResponse.json() : null;
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, appBaseUrl);
    let body;
    if (req.method === "POST" && url.pathname === "/logout") {
      if (req.headers["content-type"]?.startsWith("application/json")) return sendJson(res, 415, {});
      const secure = appOrigin.startsWith("https:") ? "; Secure" : "";
      res.setHeader("Set-Cookie", `presentation=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${secure}`);
      setSession(req, res, appOrigin);
      return res.writeHead(204).end();
    }
    if (req.method === "POST") {
      if (req.headers["content-type"]?.split(";")[0].trim().toLowerCase() !== "application/json")
        return sendJson(res, 415, { error: "expected_json" });
      try {
        body = JSON.parse(await readBody(req, PRESENTATION_BODY_LIMIT_BYTES));
      } catch (err) {
        if (err.code === "BODY_TOO_LARGE") return sendJson(res, 200, { verified: false, reason: "PRESENTATION_TOO_LARGE" });
        return sendJson(res, 400, { error: "invalid_request" });
      }
      if (!body || typeof body !== "object" || Array.isArray(body))
        return sendJson(res, 400, { error: "invalid_request" });
    }

    if ((req.method === "POST" && ["/age/request", "/age/verify"].includes(url.pathname)) ||
        (req.method === "GET" && (["/age", "/age/result"].includes(url.pathname) ||
          (url.pathname === "/callback" && url.searchParams.get("state")?.startsWith("age."))))) {
      return await handleAge(req, res, url, body, {
        discovery, clientId, idTokens, exchange, sendJson, requests, factCatalog, issuerKeys, appOrigin,
      });
    }

    if (req.method === "GET" && url.pathname === "/config") {
      return sendJson(res, 200, {
        authorization_endpoint: discovery.authorization_endpoint,
        client_id: clientId,
        // For the button's Inline mode (one-signin-inline.js): the sign-in
        // page in the frame is obeyed only when it comes from this origin.
        issuer_origin: new URL(issuer).origin,
      });
    }

    if (req.method === "POST" && url.pathname === "/token") {
      // The nonce the browser put in its authorization request: the ID token
      // must carry the same one.
      if (typeof body.nonce !== "string" || !body.nonce) return sendJson(res, 400, { error: "invalid_request", error_description: "nonce required" });
      const tokens = await exchange(body);
      if (!tokens) return sendJson(res, 502, { error: "token_exchange_failed" });
      const checked = await idTokens.verify(tokens.id_token, { audience: clientId, nonce: body.nonce });
      if (!checked.ok) return sendJson(res, 502, { error: "invalid_id_token" });

      const userinfoResponse = await fetch(discovery.userinfo_endpoint, {
        headers: { authorization: `Bearer ${tokens.access_token}` },
      });
      if (!userinfoResponse.ok) return sendJson(res, 502, { error: "invalid_userinfo" });
      const userinfo = await userinfoResponse.json().catch(() => null);
      if (typeof userinfo?.sub !== "string" || !userinfo.sub || userinfo.sub !== checked.claims.sub) {
        return sendJson(res, 502, { error: "invalid_userinfo" });
      }

      setSession(req, res, appOrigin, userinfo.sub);
      logUltidemSignIn(checked.claims, userinfo);
      return sendJson(res, 200, { id_token: tokens.id_token, userinfo });
    }

    // ===== Direct sign-in via an anonymous-credential PRESENTATION ==========
    //
    // POST /signin/request mints a presentation request — this site's canonical
    // origin, a fresh single-use nonce, and the credentials to ask for — and
    // remembers it. POST /signin/verify takes the stored request (consuming
    // the nonce) and runs @ultidem/sdk's verifySignInPresentation against OUR
    // copy of it: issuer keys from the discovery document, every BBS proof,
    // the pseudonym equality across proofs, expiry on the registry grid. No
    // call to Ultidem is made. Require JSON and bind the nonce to this browser.

    if (req.method === "POST" && url.pathname === "/signin/request") {
      // Minted SERVER-side and single-use. A page-built request would prove
      // nothing: the point is that this server knows it asked for this sign-in.
      let facts;
      try {
        facts = await factCatalog.snapshot();
      } catch {
        return sendJson(res, 503, { error: "fact_definitions_unavailable" });
      }
      try {
        const request = await requests.mint(appOrigin, signInCredentials(facts), facts.resolver);
        const secure = appOrigin.startsWith("https:") ? "; Secure" : "";
        res.setHeader("Set-Cookie", `presentation=${request.nonce}; Path=/; Max-Age=300; HttpOnly; SameSite=Lax${secure}`);
        return sendJson(res, 200, { request });
      } catch (error) {
        console.error("presentation request not minted:", error.message);
        return sendJson(res, 503, { error: "client_binding_unavailable" });
      }
    }

    if (req.method === "POST" && url.pathname === "/signin/verify") {
      // The wire contract's 64 KB presentation ceiling plus envelope slack: an
      // oversized body is rejected before any cryptography.
      const nonce = /(?:^|;\s*)presentation=([^;]+)/u.exec(req.headers.cookie ?? "")?.[1];
      const request = nonce && nonce === body.nonce && requests.take(nonce);
      if (!request) {
        return sendJson(res, 200, { verified: false, reason: "NONCE_UNKNOWN_OR_REPLAYED" });
      }
      let keys;
      let facts;
      try {
        [keys, facts] = await Promise.all([issuerKeys.keys(), factCatalog.snapshot()]);
      } catch {
        return sendJson(res, 200, { verified: false, reason: "ISSUER_KEYS_UNAVAILABLE" });
      }
      const result = await verifyPresentation({
        presentation: body.presentation,
        request,
        origin: appOrigin,
        issuerKeys: keys,
        facts,
      });
      if (!result.ok) {
        // Stable SDK reason codes — fine to log; keep the user-facing message generic.
        console.warn(`direct sign-in rejected: ${result.reason}`);
        return sendJson(res, 200, { verified: false, reason: result.reason });
      }
      // `omitted` lists requested types the user declined or does not hold —
      // indistinguishable by design. Sign-in never depends on them, but
      // anything that DOES must check this list (or `credentials`) first.
      console.log("======= Sign in with One, direct (presentation) =======");
      console.log(`sub          : ${result.sub}`);
      if (process.env.DEBUG_CLAIMS === "1") console.log(result.credentials);
      return sendJson(res, 200, {
        verified: true,
        sub: result.sub,
        email: result.email,
        credentials: result.credentials,
        omitted: result.omitted,
      });
    }

    // Static files; /callback and /login serve the SPA too (the JS reads
    // ?code=... on /callback, and starts the sign-in on /login).
    if (url.pathname.split("/").some(part => part.startsWith("."))) return sendJson(res, 404, {});
    const path = url.pathname === "/" || url.pathname === "/callback" || url.pathname === "/login"
      ? "/index.html"
      : url.pathname;
    const file = await readFile(join(import.meta.dirname, "public", path));
    res.writeHead(200, { "content-type": MIME[extname(path)] ?? "application/octet-stream" });
    res.end(file);
  } catch (err) {
    const notFound = err.code === "ENOENT";
    res.writeHead(notFound ? 404 : 500, { "content-type": "text/plain" });
    res.end(notFound ? "not found" : "Request failed");
  }
});

function sendJson(res, status, body) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

const readBody = (req, limitBytes = 1024 * 1024) =>
  new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > limitBytes) {
        reject(Object.assign(new Error("body too large"), { code: "BODY_TOO_LARGE" }));
        req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });

// The `name` claim is optional — compose it from given/family when absent.
function displayName(claims) {
  if (claims.name) return claims.name;
  const composed = [claims.given_name, claims.family_name]
    .filter(Boolean)
    .join(" ");
  return composed || "(no name shared)";
}

function logUltidemSignIn(idClaims, userinfo) {
  console.log("================ Sign in with One ================");
  console.log(`sub          : ${idClaims.sub}`);
  if (process.env.DEBUG_CLAIMS !== "1") return;
  console.log(`name         : ${displayName(userinfo)}`);
  console.log(`given_name   : ${userinfo.given_name ?? "(not shared)"}`);
  console.log(`family_name  : ${userinfo.family_name ?? "(not shared)"}`);
  // An email claim is only ever released from a valid email-fact proof, so
  // its presence is the verification; there is no email_verified flag.
  console.log(`email        : ${userinfo.email ?? "(not shared)"}`);
  console.log("--- full ID token claims ---");
  console.log(JSON.stringify(idClaims, null, 2));
  console.log("--- userinfo response ---");
  console.log(JSON.stringify(userinfo, null, 2));
  console.log("=================================================");
}

server.listen(port, "0.0.0.0", () => {
  console.log(`Sign in with One vanilla-JS PKCE example: ${appBaseUrl}`);
  console.log(`Registered redirect URI must be: ${appBaseUrl}/callback`);
});
