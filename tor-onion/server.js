/**
 * Sign in with One — from a Tor hidden service (.onion).
 *
 * A v3 onion address authenticates the connection, so the provider
 * accepts an HTTP redirect URI for this service. Use HTTPS on the public web.
 * The subject belongs to the OAuth client. Register a separate client for
 * the onion service if it needs a different subject from your public site.
 *
 * Verify control of the onion address in the developer dashboard before
 * using direct sign-in. The extension can then present credentials on
 * this origin in a browser that supports the extension and page crypto.
 */
import { ageRoutes } from "./age-routes.js";
import express from "express";
import escapeHtml from "escape-html";
import session from "express-session";
import { LRUCache } from "lru-cache";
import { promisify } from "node:util";

import * as client from "openid-client";
import {
  ClientBindingCache,
  IdTokenVerifier,
  FactCatalog,
  factSnapshotFrom,
  IssuerKeyCache,
  PRESENTATION_BODY_LIMIT_BYTES,
  PresentationRequestStore,
  appOriginOf,
  presentationBodyLimitErrorHandler,
  verifyPresentation,
} from "./ultidem-verify.js";

const secret = process.env.SESSION_SECRET?.trim();
if (!secret || ["change-me", "dev-only-change-me"].includes(secret)) {
  throw new Error("Generate SESSION_SECRET with openssl rand -hex 32");
}

// Express 4 does not forward rejected promises.
const route = handler => (req, res, next) => handler(req, res).catch(next);
const lifetime = 60 * 60 * 1000;
class Sessions extends session.Store {
  data = new LRUCache({ max: 1024, ttl: lifetime });
  get(id, done) { done(null, structuredClone(this.data.get(id))); }
  set(id, value, done) { this.data.set(id, JSON.parse(JSON.stringify(value))); done?.(); }
  destroy(id, done) { this.data.delete(id); done?.(); }
}

const issuer = process.env.ULTIDEM_ISSUER_URI ?? "https://oauth.ultidem.com";
const clientId = process.env.ULTIDEM_CLIENT_ID;
const clientSecret = process.env.ULTIDEM_CLIENT_SECRET;
// The public .onion origin users reach this app on, e.g.
// http://abcd…​xyz.onion — set it after Tor mints the address (see README).
const appBaseUrl = process.env.APP_BASE_URL;
// The app listens here inside the container; the Tor hidden service forwards
// onion:80 → app:PORT (see tor/torrc). Not the user-facing address.
const port = Number(process.env.PORT ?? 4017);

if (!clientId || !clientSecret || !appBaseUrl) {
  console.error(
    "Set ULTIDEM_CLIENT_ID, ULTIDEM_CLIENT_SECRET and APP_BASE_URL " +
      "(your http://<onion>.onion address) — see .env.example / README.",
  );
  process.exit(1);
}

const redirectUri = `${appBaseUrl.replace(/\/+$/, "")}/callback`;

// This app's canonical .onion origin — every proof is bound to
// this exact string. Ultidem allows http for
// .onion (and loopback) only, and so does the SDK's canonicalOrigin rule.
const appOrigin = appOriginOf(appBaseUrl);

// The SDK includes the identity schema even with no fact definitions.
const factCatalog = new FactCatalog(process.env.ULTIDEM_FACTS_URL ?? "https://one.ultidem.com/api/credentials/facts");
const facts = await factSnapshotFrom([]);
const requests = new PresentationRequestStore({
  bindings: new ClientBindingCache({ issuer, clientId, clientSecret }),
});
const issuerKeys = new IssuerKeyCache(issuer);
// The IdP (oauth.ultidem.com) is reached over CLEARNET, server-to-server —
// only the user↔app hop goes over Tor. Discovery is against the https issuer,
// so no allowInsecureRequests is needed (that would only be for an http issuer).
// allowInsecureRequests is only needed when pointing at an http:// issuer
// (e.g. a locally-run IdP) — never in production.
const config = await client.discovery(
  new URL(issuer),
  clientId,
  clientSecret,
  undefined,
  issuer.startsWith("http://")
    ? { execute: [client.allowInsecureRequests] }
    : undefined,
);
// ID tokens are ML-DSA-87; their signature is checked with
// @ultidem/sdk against the IdP's JWKS (see ultidem-verify.js).
const idTokens = new IdTokenVerifier({
  issuer: config.serverMetadata().issuer,
  jwksUri: config.serverMetadata().jwks_uri,
});

const app = express();
app.use(
  session({
    secret,
    proxy: appOrigin.startsWith("https:"),
    store: new Sessions(),
    cookie: { httpOnly: true, sameSite: "lax", secure: appOrigin.startsWith("https:"), maxAge: lifetime },
    resave: false,
    saveUninitialized: false,
  }),
);
// JSON bodies for /signin/* (extension-signin.js). The limit is the wire
// contract's 64 KB presentation ceiling plus envelope slack. Static serves
// the extension bridge from public/.
app.use(express.json({ limit: PRESENTATION_BODY_LIMIT_BYTES }));
// Registered right after the parser so it catches the parser's own failure:
// an oversized body comes back as the wire contract's PRESENTATION_TOO_LARGE
// JSON, not Express's HTML 413.
app.use(presentationBodyLimitErrorHandler);
app.use((req, res, next) => {
  if (req.method === "POST") {
    if (req.path === "/logout") {
      if (!req.headers["content-type"]?.startsWith("application/json")) return next();
      return res.sendStatus(415);
    }
    if (!req.is("application/json")) return res.sendStatus(415);
    if (!req.body || Array.isArray(req.body) || req.headers["content-length"] === "0") return res.sendStatus(400);
  }
  next();
});
app.use(express.static("public"));
ageRoutes(app, { config, clientId, redirectUri, idTokens, appOrigin, requests, issuerKeys, factCatalog });

const page = (body) => `<!doctype html>
<meta charset="utf-8">
<title>One over Tor (.onion) example</title>
<link rel="stylesheet" href="/one-signin.css">
<body style="font-family: system-ui; max-width: 40rem; margin: 4rem auto;">
<p>This site asks for no name, email or picture.</p>
${body}
</body>`;

const extensionNote = "This button needs the One extension. Tor Browser uses permanent private browsing by default. In that mode, the extension cannot keep an identity, so using your phone is easier.";

app.get("/", (req, res) => {
  if (req.session.user) return res.redirect("/profile");
  res.send(
    page(
      `<h1>One + Tor (.onion)</h1>
       <p>To sign in with your phone, choose Sign in with One and scan the QR code with the One app on your phone.</p>
       <p data-one-signin issuer="${escapeHtml(new URL(issuer).origin)}"><a class="one-signin" href="/login"><span class="one-signin__mark" aria-hidden="true"></span>Sign in with One</a></p>
       <hr>
       <h2>Sign in directly</h2>
       <p>${extensionNote}</p>
       <button id="ext-signin">Sign in with the One extension</button>
       <p id="ext-status" role="status" aria-live="polite"></p>
       <div id="ext-result" aria-live="polite"></div>
       <script src="/extension-signin.js"></script>
       <script src="/one-signin-inline.js" defer></script>`,
    ),
  );
});

app.get("/login", route((req, res) => startAuthorization(req, res, false)));
app.get("/confirm", route((req, res) => startAuthorization(req, res, true)));

async function startAuthorization(req, res, confirming) {
  if (confirming && !req.session.user?.sub) return res.redirect("/");
  const codeVerifier = client.randomPKCECodeVerifier();
  const state = client.randomState();
  // The nonce binds the ID token to this authorization request.
  const nonce = client.randomNonce();
  // Starting either flow replaces the entire previous request, including its purpose.
  req.session.authorization = {
    codeVerifier, state, nonce,
    ...(confirming && { confirmSub: req.session.user.sub }),
  };

  const authUrl = client.buildAuthorizationUrl(config, {
    redirect_uri: redirectUri,
    scope: "openid",
    ...(confirming && { prompt: "login" }),
    code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
    code_challenge_method: "S256",
    state,
    nonce,
  });
  res.redirect(authUrl.href);
}

function confirmationResult(req, res, message) {
  req.session.confirmationMessage = message;
  res.redirect("/profile");
}

app.get("/callback", route(async (req, res) => {
  const pending = req.session.authorization;
  if (!pending) return res.status(400).send("Sign-in failed");
  const { codeVerifier, state, nonce, confirmSub } = pending;
  const user = req.session.user;
  const confirming = "confirmSub" in pending;
  if (confirming && (!user || user.sub !== confirmSub)) {
    return res.status(400).send("Confirmation failed.");
  }
  try {
    // A stale callback must not consume a newer sign-in request.
    if (req.query.state !== state) throw new Error("Unexpected state");
    delete req.session.authorization;
    const tokens = await client.authorizationCodeGrant(
      config,
      new URL(req.originalUrl, appBaseUrl),
      { pkceCodeVerifier: codeVerifier, expectedState: state, expectedNonce: nonce },
    );
    const checked = await idTokens.verify(tokens.id_token, { audience: clientId, nonce });
    if (!checked.ok) throw new Error(`id_token refused: ${checked.reason}`);
    const { sub } = checked.claims;
    if (confirming) {
      if (sub !== confirmSub) {
        return confirmationResult(req, res, "That was a different One ID. You are still signed in as before.");
      }
      const age = req.session.age;
      await promisify(req.session.regenerate.bind(req.session))();
      req.session.user = user;
      req.session.age = age;
      return confirmationResult(req, res, "Confirmed. The same One ID just approved again.");
    }

    await promisify(req.session.regenerate.bind(req.session))();
    req.session.user = { sub };
    res.redirect("/profile");
  } catch (err) {
    const cancelled = err instanceof client.AuthorizationResponseError && err.error === "access_denied";
    if (confirming) {
      return confirmationResult(req, res, cancelled
        ? "Confirmation cancelled. You are still signed in."
        : "Confirmation failed. You are still signed in.");
    }
    if (cancelled) {
      return res.send(page('<h1>Sign-in cancelled</h1><a href="/">Back to home</a>'));
    }
    console.error("Callback failed");
    res.status(400).send(page(`<h1>Sign-in failed</h1>`));
  }
}));

app.get("/profile", (req, res) => {
  const user = req.session.user;
  if (!user) return res.redirect("/");
  const { sub } = user;
  const message = req.session.confirmationMessage;
  delete req.session.confirmationMessage;
  res.set("Cache-Control", "no-store");
  res.send(
    page(
      `<h1>Signed in over Tor</h1>
       ${message ? `<p role="status">${escapeHtml(message)}</p>` : ""}
       <p>Your <code>sub</code> for this site is <code>${escapeHtml(sub)}</code>.</p>
       <hr>
       <one-age></one-age><script src="/age.js"></script>
       <h2>Confirm it's still you</h2>
       <p>Approve again with the One app on your phone to confirm you are using the same One ID.</p>
       <p><a class="one-signin" href="/confirm">Confirm with One</a></p>
       <h3>Check for the same One ID in this browser</h3>
       <p>${extensionNote}</p>
       <button id="ext-signin" data-oauth-sub="${escapeHtml(sub)}">Prove it's the same subject</button>
       <p id="ext-status" role="status" aria-live="polite"></p>
       <div id="ext-result" aria-live="polite"></div>
       <hr>
       <form method="post" action="/logout"><button>Log out</button></form>
       <script src="/extension-signin.js"></script>`,
    ),
  );
});

app.post("/logout", (req, res) => {
  req.session.destroy(() => res.redirect("/"));
});

// The extension proves the user's identity for this client, origin and nonce.
app.post("/signin/request", route(async (req, res) => {
  // Minted SERVER-side and single-use. A page-built request would prove
  // nothing: the point is that this server knows it asked for this sign-in.
  try {
    const request = await requests.mint(appOrigin, [], facts.resolver);
    req.session.signin = request.nonce;
    res.json({ request });
  } catch {
    console.error("Could not create a sign-in request");
    res.status(503).json({ error: "client_binding_unavailable" });
  }
}));

app.post("/signin/verify", route(async (req, res) => {
  const { nonce, presentation } = req.body ?? {};
  // Consume first: whatever happens next, this nonce is spent.
  const request = nonce === req.session.signin && requests.take(nonce);
  if (!request) {
    return res.json({ verified: false, reason: "NONCE_UNKNOWN_OR_REPLAYED" });
  }

  let keys;
  try {
    keys = await issuerKeys.keys();
  } catch {
    return res.json({ verified: false, reason: "ISSUER_KEYS_UNAVAILABLE" });
  }

  const result = await verifyPresentation({
    presentation,
    request,
    origin: appOrigin,
    issuerKeys: keys,
    facts,
  });
  if (!result.ok) {
    // Stable SDK reason codes — fine to log; keep the user-facing message generic.
    console.warn(`direct sign-in rejected: ${result.reason}`);
    return res.json({ verified: false, reason: result.reason });
  }

  // A profile proof must not replace the current OAuth user.
  if (!req.session.user) {
    await promisify(req.session.regenerate.bind(req.session))();
    req.session.user = { sub: result.sub };
  }
  res.json({ verified: true, sub: result.sub });
}));

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = err.status >= 400 && err.status < 500 ? err.status : 500;
  res.status(status).type("text").send("Request failed");
});

app.listen(port, "0.0.0.0", () => {
  console.log(`Sign in with One Tor (.onion) example listening on :${port}`);
  console.log(`Public address (APP_BASE_URL): ${appBaseUrl}`);
  console.log(`Registered redirect URI must be: ${redirectUri}`);
});
