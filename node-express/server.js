/**
 * Sign in with One — Express + openid-client (v6).
 *
 * Flow: GET /login builds an authorization URL (PKCE S256) and redirects the
 * user to Ultidem; the user approves the request with their One browser
 * extension (or phone via QR); Ultidem redirects back to GET /callback with a
 * code; we exchange it for tokens, log the subject and display the claims on /profile.
 *
 * This example also demonstrates a SECOND sign-in path: direct browser-
 * extension sign-in, no redirect. The server mints a presentation request.
 * The extension answers with an anonymous-credential
 * presentation, and this server verifies it OFFLINE with @ultidem/sdk. The
 * `sub` it yields is the user's pseudonym for this app — identical to the OAuth
 * one. See POST /signin/request, POST /signin/verify, ultidem-verify.js and
 * public/extension-signin.js.
 *
 * And a THIRD thing on top of either sign-in: verification checks. GET /verify
 * asks the extension to prove facts about the signed-in user — over 18, a
 * citizenship, their legal name from an identity document, a verified email —
 * each one a zero-knowledge proof over a credential an Ultidem issuer signed,
 * verified offline here and bound to the same `sub`. GET /restricted is a
 * feature gated on the result. See POST /verify/request and /verify/submit,
 * and public/verify.js.
 */
import { ageRoutes } from "./age-routes.js";
import express from "express";
import session from "express-session";
import { LRUCache } from "lru-cache";
import { promisify } from "node:util";

import {
  acceptsDirectProof, checkEvidence, directMinimum, hasStrongAssurance,
  oidcMinimum, oidcProof, recordChecks, requestEntry, retryHint,
} from "./account-checks.js";
import * as client from "openid-client";
import {
  FactCatalog,
  IssuerKeyCache,
  PRESENTATION_BODY_LIMIT_BYTES,
  ClientBindingCache,
  IdTokenVerifier,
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
const appBaseUrl = process.env.APP_BASE_URL ?? "http://localhost:4001";
const port = Number(process.env.PORT || new URL(appBaseUrl).port || 4001);
const redirectUri = `${appBaseUrl}/callback`;
const scope = "openid profile email";

// This app's canonical site origin — must byte-match the page's
// window.location.origin: it must be a client-binding origin, every proof
// is bound to it, and the extension refuses a request for any other origin.
const appOrigin = appOriginOf(appBaseUrl);

// What the direct sign-in asks for beyond the (implicit) identity credential.
// `identity:core` is always proven and never listed. Ask for less and the
// consent prompt is shorter; ask for `disclose: []` and you learn only that a
// verified email exists, not which. `maxAgeDays` additionally discloses the
// month the address was verified and bounds its age.
//
// Facts are named by their published definition's `name` and value names;
// `facts.entry(...)` turns that into the wire form (fact IDs + slot names).
const signInCredentials = (facts) => [
  facts.entry("email", ["email"], { maxAgeDays: 365 }),
].filter(Boolean);

// The verification checks /verify offers. Each asks for ONE proof and names
// the values it needs disclosed. A predicate (`over_18`, `citizen`) can only
// ever be disclosed as 1 — the holder omits the proof otherwise, and that is
// indistinguishable from declining.
//
// Age is one check with several thresholds, so the age checks form a GROUP and
// a request carries at most one of them: asking for over_21 and over_18 in one
// entry would get NO proof from a 19-year-old (the holder cannot disclose an
// unestablished over_21, so it omits the whole proof). Ask for the threshold
// the feature needs. Proving a higher one covers the lower areas.
//
// Citizenships are separate facts (`citizen_gb`, `citizen_ca`, …), so several
// can go in one request — someone with two passports holds two. Each is one
// consent row, and a request carries at most 8 entries in total.
const CITIZENSHIPS = (process.env.VERIFY_CITIZENSHIPS ?? "US,GB,CA,AU,NZ")
  .split(",")
  .map((code) => code.trim().toUpperCase())
  .filter((code) => /^[A-Z]{2}$/u.test(code));
// Pill name, and the status as the passport itself states it (a UK passport
// reads "British Citizen").
const COUNTRIES = {
  US: ["United States", "US citizen"],
  GB: ["United Kingdom", "British citizen"],
  CA: ["Canada", "Canadian citizen"],
  AU: ["Australia", "Australian citizen"],
  NZ: ["New Zealand", "New Zealand citizen"],
};
const MAX_CREDENTIALS_PER_REQUEST = 8;
const SINGLE_CHOICE_GROUPS = ["age", "document"];
const AGE_THRESHOLDS = [16, 18, 21];
const ageCheck = (threshold) => ({
  label: `Over ${threshold}`,
  fact: "age",
  disclose: [`over_${threshold}`],
  group: "age",
  threshold,
});
const VERIFICATION_CHECKS = {
  ...Object.fromEntries(AGE_THRESHOLDS.map((t) => [`age${t}`, ageCheck(t)])),
  ...Object.fromEntries(CITIZENSHIPS.map((code) => [`citizen_${code.toLowerCase()}`, {
    label: COUNTRIES[code]?.[1] ?? `Citizen of ${code}`,
    short: COUNTRIES[code]?.[0] ?? code,
    country: code,
    fact: `citizen_${code.toLowerCase()}`,
    disclose: ["citizen"],
    group: "citizenship",
  }])),
  // The document's name and date of birth are ONE credential
  // (`document_identity`), so these two are alternatives, not a pair: a request
  // may name a fact once. The first discloses the name and nothing else — the
  // date of birth stays hidden in the proof, and the age checks above answer
  // "old enough" without it. Ask for the date itself only when you need it.
  name: {
    label: "Legal name",
    fact: "document_identity",
    disclose: ["given_name", "family_name"],
    group: "document",
  },
  name_dob: {
    label: "Legal name and date of birth",
    fact: "document_identity",
    disclose: ["given_name", "family_name", "birthdate"],
    group: "document",
  },
  email: {
    label: "Verified email address",
    fact: "email",
    disclose: ["email"],
    maxAgeDays: 365,
  },
};

// Pending presentation requests (keyed by nonce), the cached issuer keys and
// the cached fact definitions (each checked against its ID).
// Every request carries this app's client binding: subjects are keyed on the
// client, and the extension only accepts a client the IdP binds to this origin.
const requests = new PresentationRequestStore({
  bindings: new ClientBindingCache({ issuer, clientId, clientSecret }),
});

// A request, or a 503 when the IdP cannot hand out the client binding.
async function mintRequest(res, credentials, facts) {
  try {
    return await requests.mint(appOrigin, credentials, facts.resolver);
  } catch (error) {
    console.error("presentation request not minted:", error.message);
    res.status(503).json({ error: "client_binding_unavailable" });
    return null;
  }
}
const issuerKeys = new IssuerKeyCache(issuer);
const factCatalog = new FactCatalog(
  process.env.ULTIDEM_FACTS_URL ?? "https://one.ultidem.com/api/credentials/facts",
);

// This app's accounts, keyed on `sub` — the user's pseudonym for this app,
// identical whichever path signed them in. A real app keeps this in its
// database; in memory here, so it resets when the server restarts.
//
// Claims are MERGED, never overwritten: a returning OAuth sign-in may be
// authentication-only (scope collapses to `openid`, the token carries only
// `sub`), and a direct sign-in discloses only what was asked for. Neither
// means the user's name or email went away.
const accounts = new LRUCache({ max: 1024, ttl: 24 * lifetime });
const PROFILE_CLAIMS = ["name", "given_name", "family_name", "email"];

function accountFor(sub) {
  let account = accounts.get(sub);
  if (!account) {
    account = { sub, profile: {}, checks: {} };
    accounts.set(sub, account);
  }
  for (const [id, check] of Object.entries(account.checks)) {
    if (check.exp * 1000 <= Date.now()) delete account.checks[id];
  }
  return account;
}

// A returning browser: the `sub` that last signed in here, in a long-lived
// cookie. It decides only what the next direct sign-in ASKS for — never who is
// signed in (that is always the verified presentation's sub). A forged or
// stale value can only make this app ask for less.
const RETURNING_COOKIE = "ultidem_returning";

function returningAccount(req) {
  const match = /(?:^|;\s*)ultidem_returning=([^;]+)/u.exec(req.headers.cookie ?? "");
  try { return match ? accounts.get(decodeURIComponent(match[1])) ?? null : null; }
  catch { return null; }
}

function rememberReturning(res, sub) {
  res.cookie(RETURNING_COOKIE, sub, {
    secure: appOrigin.startsWith("https:"),
    httpOnly: true,
    sameSite: "lax",
    maxAge: 365 * 24 * 60 * 60 * 1000,
  });
}

// The One wordmark (the same SVG one.ultidem.com draws): the "o" is the app
// icon and carries the brand gradient, "ne" take the text colour. The "e" is
// Geologica's (SIL Open Font License).
const ONE_WORDMARK = `<svg class="brand-wordmark" viewBox="0 0 167.3 50" fill="none" stroke-width="13" role="img" aria-label="One"><defs><linearGradient id="one-wordmark-gradient" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="0" y2="50"><stop offset="0%" stop-color="#5000dd"/><stop offset="55%" stop-color="#6937f5"/><stop offset="100%" stop-color="#aa00a5"/></linearGradient></defs><circle cx="25" cy="25" r="18.5" stroke="url(#one-wordmark-gradient)"/><path d="M65.5 50 V25 A18.5 18.5 0 0 1 102.5 25 V50" stroke="currentColor"/><path d="M143.93 50Q136.2 50 130.35 46.87Q124.51 43.74 121.26 38.12Q118 32.51 118 25.01Q118 19.55 119.89 14.97Q121.78 10.39 125.22 7.04Q128.65 3.69 133.3 1.84Q137.95 0 143.5 0Q149.59 0 154.36 2.15Q159.12 4.3 162.24 8.16Q165.37 12.02 166.6 17.21Q167.84 22.39 166.8 28.48H130.63Q130.64 31.73 132.35 34.17Q134.07 36.61 137.17 37.98Q140.27 39.35 144.41 39.35Q148.54 39.35 152.27 38.22Q156.01 37.1 159.32 34.8L163.85 44.16Q161.64 45.9 158.27 47.22Q154.89 48.54 151.13 49.27Q147.38 50 143.93 50ZM131.46 19.07H153.71Q153.61 14.91 150.83 12.49Q148.05 10.07 143.15 10.07Q138.29 10.07 135.09 12.49Q131.9 14.91 131.46 19.07Z" fill="currentColor"/></svg>`;

function mergeProfile(account, claims) {
  for (const key of PROFILE_CLAIMS) {
    if (typeof claims[key] === "string" && claims[key].length > 0) account.profile[key] = claims[key];
  }
}

if (!clientId || !clientSecret) {
  console.error(
    "Set ULTIDEM_CLIENT_ID and ULTIDEM_CLIENT_SECRET (see .env.example).",
  );
  process.exit(1);
}

// Fetch the provider's endpoints from its discovery document once at startup.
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

// ID tokens are ML-DSA-87, which openid-client's JOSE layer does
// not verify. openid-client checks the claims of a token it got straight from
// the token endpoint over TLS; the signature is checked here, with
// @ultidem/sdk, against the JWKS the discovery document names.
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
// contract's 64 KB presentation ceiling plus envelope slack: an oversized
// body is rejected before any cryptography.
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
// Serves /extension-signin.js. The /signin/* routes and
// the static files are intentionally reachable without a session.
app.use(express.static("public"));
ageRoutes(app, { config, clientId, redirectUri, idTokens, appOrigin, requests, issuerKeys, factCatalog });

// The shell every page shares. `req` decides the nav (signed in or not) and
// which link is current; `title` names the tab.
const page = (req, title, body) => {
  const user = req.session.user;
  const links = [
    [user ? "/profile" : "/", user ? "Account" : "Home"],
    ["/verify", "Verify"],
    ["/restricted/18", "Age areas"],
    user ? ["/logout", "Log out"] : ["/login", "Sign in"],
  ];
  const current = req.path.startsWith("/restricted") ? "/restricted/18" : req.path;
  const nav = links
    .map(([href, label]) => href === "/logout" ? '<form method="post" action="/logout"><button>Log out</button></form>' :
      `<a href="${href}"${href === current ? ' aria-current="page"' : ""}>${label}</a>`)
    .join("");
  return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} · One Express example</title>
<link rel="icon" href="/one-icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/style.css">
<link rel="stylesheet" href="/one-signin.css">
<header class="site-header">
  <div class="inner">
    <a class="brand" href="/">${ONE_WORDMARK} <small>Express example</small></a>
    <nav class="site-nav">${nav}</nav>
  </div>
</header>
<main>
${body}
</main>
</html>`;
};

app.get("/", (req, res) => {
  if (req.session.user) return res.redirect("/profile");
  res.send(
    page(
      req,
      "Home",
      `<h1 class="page-title">Sign in with One</h1>
       <p class="lede">Two ways in, one identity: both give this site the same
       pseudonymous <code>sub</code>, which differs for each app.</p>

       <div class="grid-2">
         <section class="card">
           <h2>OAuth redirect</h2>
           <p class="hint">The standard OpenID Connect flow. Approve with the
           One extension, or scan a QR code with the One app.</p>
           <div class="actions" data-one-signin issuer="${escapeHtml(new URL(issuer).origin)}"><a class="one-signin" href="/login"><span class="one-signin__mark" aria-hidden="true"></span>Sign in with One</a></div>
         </section>
         <section class="card">
           <h2>Direct, with the extension</h2>
           <p class="hint">No redirect. The extension answers this server's
           single-use request with zero-knowledge proofs, verified offline here.</p>
           <div class="actions"><button id="ext-signin" class="btn-secondary">Sign in with the One extension</button></div>
           <p id="ext-status" role="status" aria-live="polite"></p>
           <div id="ext-result" aria-live="polite"></div>
         </section>
       </div>

       <section class="card">
         <h2>Verification checks</h2>
         <p class="hint">Beyond sign-in: prove you are over 16, 18 or 21, a
         citizen, your legal name or a verified email — sharing only what the
         check needs.</p>
         <div class="actions"><a class="btn btn-secondary" href="/verify">Run verification checks</a></div>
       </section>
       <script src="/extension-signin.js"></script>
       <script src="/one-signin-inline.js" defer></script>`,
    ),
  );
});

app.get("/login", route(async (req, res) => {
  delete req.session.pendingVerification;
  // PKCE verifier and state must be fresh per authorization request and
  // survive the redirect — store them in the session.
  const codeVerifier = client.randomPKCECodeVerifier();
  const state = client.randomState();
  // The nonce binds the ID token to this authorization request.
  const nonce = client.randomNonce();
  req.session.codeVerifier = codeVerifier;
  req.session.state = state;
  req.session.nonce = nonce;

  const authUrl = client.buildAuthorizationUrl(config, {
    redirect_uri: redirectUri,
    scope,
    code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
    code_challenge_method: "S256",
    state,
    nonce,
  });
  res.redirect(authUrl.href);
}));

app.get("/callback", route(async (req, res) => {
  if (!req.session.state) return res.status(400).send("Sign-in failed");
  try {
    const tokens = await client.authorizationCodeGrant(
      config,
      new URL(req.originalUrl, appBaseUrl),
      {
        pkceCodeVerifier: req.session.codeVerifier,
        expectedState: req.session.state,
        expectedNonce: req.session.nonce,
      },
    );
    delete req.session.codeVerifier;
    delete req.session.state;
    const nonce = req.session.nonce;
    delete req.session.nonce;

    // Claims from the ID token, once its ML-DSA-87 signature verifies.
    const checked = await idTokens.verify(tokens.id_token, { audience: clientId, nonce });
    if (!checked.ok) throw new Error(`id_token refused: ${checked.reason}`);
    const idClaims = checked.claims;
    // Verification never starts or updates a login. Keep only the requested
    // answers for the exchange shown on /verify.
    const pending = req.session.pendingVerification;
    if (pending) {
      delete req.session.pendingVerification;
      if (req.session.user?.sub !== idClaims.sub) {
        req.session.verificationError = "SUBJECT_NOT_SIGNED_IN_USER";
        return res.redirect("/verify");
      }
      const requested = pending.claimsRequest?.id_token.verified_claims.claims ?? {};
      const verifiedClaims = [idClaims.verified_claims].flat().filter(Boolean).map(group => ({
        verification: { assurance_level: group.verification?.assurance_level },
        claims: Object.fromEntries(Object.keys(requested).filter(key => group.claims?.[key] !== undefined)
          .map(key => [key, group.claims[key]])),
      }));
      const email = Object.hasOwn(pending.minimums, "email") ? idClaims.email : undefined;
      const checks = checksFromVerifiedClaims(pending.minimums, verifiedClaims, email);
      recordChecks(accountFor(idClaims.sub), checks, idClaims.exp);
      req.session.lastVerification = {
        checks, claimsRequest: pending.claimsRequest,
        idToken: { verified_claims: verifiedClaims, email },
      };
      return res.redirect("/verify");
    }
    // Claims from the userinfo endpoint (checked against the same sub)
    const userinfo = await client.fetchUserInfo(
      config,
      tokens.access_token,
      idClaims.sub,
    ).catch(() => {
      // The library error may contain the rejected response body.
      throw new Error("Invalid UserInfo");
    });

    logUltidemSignIn(idClaims, userinfo);

    // One session shape for both sign-in paths: `sub` is the account key
    // either way (the same pseudonym), `via` says which path created it.
    mergeProfile(accountFor(idClaims.sub), userinfo);
    rememberReturning(res, idClaims.sub);
    await promisify(req.session.regenerate.bind(req.session))();
    req.session.user = { sub: idClaims.sub, via: "oauth", idClaims, userinfo };

    res.redirect("/profile");
  } catch (err) {
    // The user pressed Deny on Ultidem's consent screen: an ordinary outcome,
    // returned as ?error=access_denied, not a failure to debug.
    // openid-client raises it as an AuthorizationResponseError.
    if (err instanceof client.AuthorizationResponseError && err.error === "access_denied") {
      delete req.session.codeVerifier;
      delete req.session.state;
      delete req.session.nonce;
      delete req.session.pendingVerification;
      return res.send(
        page(req, "Sign-in cancelled", `<section class="card gate">
              <div class="icon">↩︎</div>
              <h1>Sign-in cancelled</h1>
              <p class="hint">You chose not to sign in with One. Nothing was shared.</p>
              <div class="actions"><a class="btn btn-secondary" href="/">Back to home</a></div>
            </section>`),
      );
    }
    console.error("Callback failed");
    res.status(400).send(page(req, "Sign-in failed", `<section class="card">
      <h1 class="page-title">Sign-in failed</h1>
      <div class="actions"><a class="btn btn-secondary" href="/">Back to home</a></div>
    </section>`));
  }
}));

app.get("/profile", (req, res) => {
  const user = req.session.user;
  if (!user) return res.redirect("/");
  const account = accountFor(user.sub);
  const { profile } = account;
  const oauth = user.via === "oauth";
  const hasName = Boolean(profile.name || profile.given_name || profile.family_name);
  res.send(
    page(
      req,
      "Account",
      `<h1 class="page-title">${hasName ? escapeHtml(displayName(profile)) : "Signed in"}</h1>
       <p class="lede">${oauth
         ? "Signed in with One (OAuth redirect)."
         : "Signed in directly with the One extension — no redirect, verified offline by this server."}</p>

       <section class="card">
         <h2>Your account</h2>
         <!-- An email claim is released only from a valid email proof; there
              is no email_verified flag. See ../ACCOUNT-VERIFICATION.md. -->
         ${oauth && Object.keys(user.userinfo).length <= 1 && hasName
           ? `<p class="hint">This sign-in was authentication-only (a returning
              user's token carries just <code>sub</code>); the details below are
              from this account's earlier sign-ins.</p>`
           : ""}
         <dl class="kv">
           <dt>Name</dt><dd>${hasName
             ? escapeHtml(displayName(profile))
             : `<span class="badge">not shared</span>`}</dd>
           <dt>Email</dt><dd>${profile.email
             ? `${escapeHtml(profile.email)} <span class="badge ok">Verified</span>`
             : '<span class="badge">not shared</span> <a href="/verify?check=email">Add a verified email</a>'}</dd>
           <dt>Subject</dt><dd><code>${escapeHtml(user.sub)}</code></dd>
         </dl>
         ${oauth
           ? `<details>
                <summary>ID token claims</summary>
                <pre>${escapeHtml(JSON.stringify(user.idClaims, null, 2))}</pre>
              </details>
              <details>
                <summary>Userinfo response</summary>
                <pre>${escapeHtml(JSON.stringify(user.userinfo, null, 2))}</pre>
              </details>`
           : `<p class="hint">A direct sign-in carries no name: the extension proves
              identity and discloses only what this site asked for — your email
              the first time, then nothing it already has, so returning sign-ins
              don't ask again. Sign in with the OAuth redirect to share profile
              fields — you'll land on this same account, because both paths
              yield the same <code>sub</code>.</p>
              <details>
                <summary>Verified credentials</summary>
                <pre>${escapeHtml(JSON.stringify(user.credentials ?? [], null, 2))}</pre>
              </details>`}
       </section>

       <one-age></one-age><script src="/age.js"></script>
       <section class="card">
         <h2>Verification checks</h2>
         ${renderVerifiedSummary(account.checks)}
         <div class="actions">
           <a class="btn" href="/verify">Run verification checks</a>
         </div>
         <span class="field-label">Age-gated areas</span>
         ${ageAreaLinks()}
       </section>

       ${oauth
         ? `<section class="card">
              <h2>Same subject, no redirect</h2>
              <p class="hint">Sign in again directly with the extension — a fresh
              proof, verified offline by this server — and watch the same
              <code>sub</code> come back. A match also shows the holder of this
              pseudonym is present right now (the step-up / recovery check).</p>
              <div class="actions"><button id="ext-signin" class="btn-secondary" data-oauth-sub="${escapeHtml(user.sub)}">Prove it's the same subject</button></div>
              <p id="ext-status" role="status" aria-live="polite"></p>
              <div id="ext-result" aria-live="polite"></div>
            </section>
            <script src="/extension-signin.js"></script>`
         : ""}`,
    ),
  );
});

app.post("/logout", (req, res) => {
  // Ultidem is sessionless — logout is purely local to this app.
  req.session.destroy(() => res.redirect("/"));
});

// ---------------------------------------------------------------------------
// Direct sign-in via an anonymous-credential PRESENTATION.
//
// POST /signin/request mints a presentation request — this site's canonical origin, a
// fresh single-use nonce, and the credentials to ask for — and remembers it.
// The extension shows the user one consent row per requested credential,
// then generates one zero-knowledge proof per credential (plus the mandatory
// identity proof), each bound to the origin, the nonce and the request hash.
//
// POST /signin/verify takes the stored request (consuming the nonce) and runs
// @ultidem/sdk's verifySignInPresentation: structure against OUR copy of the
// request, issuer keys from the discovery document, every BBS proof, the
// pseudonym equality across proofs, expiry on the registry grid. No call to
// Ultidem is made. What comes back is this app's pseudonym `sub` and the
// disclosed values — a shared email can link accounts.
// ---------------------------------------------------------------------------

app.post("/signin/request", route(async (req, res) => {
  let facts;
  try {
    facts = await factCatalog.snapshot();
  } catch {
    return res.status(503).json({ error: "fact_definitions_unavailable" });
  }
  // Ask only for what this app does not already have. The OAuth path behaves
  // the same way: a returning user's approval is authentication-only.
  //  - Signed in already: this is the possession proof, identity only.
  //  - A returning browser whose account holds a verified email, or whose
  //    user was already asked for one (and may have declined): identity only.
  //    The profile offers "Add a verified email" for the latter.
  //  - Otherwise, a first sign-in: ask for the email too.
  const returning = returningAccount(req);
  const alreadyHave = Boolean(returning?.profile.email || returning?.emailAsked);
  const credentials = req.session.user || alreadyHave ? [] : signInCredentials(facts);
  // Minted SERVER-side and single-use. A page-built request would prove
  // nothing: the point is that this server knows it asked for this sign-in.
  const request = await mintRequest(res, credentials, facts);
  if (request) {
    req.session.signin = request.nonce;
    res.json({ request });
  }
}));

app.post("/signin/verify", route(async (req, res) => {
  const { nonce, presentation } = req.body ?? {};
  // Consume first: whatever happens next, this nonce is spent.
  const request = nonce === req.session.signin && requests.take(nonce);
  if (!request) {
    return res.json({ verified: false, reason: "NONCE_UNKNOWN_OR_REPLAYED" });
  }

  const result = await verifyAgainst(request, presentation);
  if (!result.ok) {
    // Stable SDK reason codes — fine to log; keep the user-facing message generic.
    console.warn(`direct sign-in rejected: ${result.reason}`);
    return res.json({ verified: false, reason: result.reason });
  }

  // `omitted` lists requested types the user declined or does not hold —
  // indistinguishable by design. Sign-in itself never depends on them, but
  // anything that DOES (an email-gated feature, an age gate) must check this
  // list (or `credentials`) before proceeding. `ok: true` alone is not
  // "every requested credential was proven".

  console.log("======= Sign in with One, direct (presentation) =======");
  console.log(`sub          : ${result.sub}`);
  if (process.env.DEBUG_CLAIMS === "1") console.log(result.credentials);

  const verdict = {
    verified: true,
    sub: result.sub,
    email: result.email,
    credentials: result.credentials,
    omitted: result.omitted,
  };

  // Already signed in: this presentation is the profile's possession proof
  // ("Prove it's the same subject"), not a new sign-in. Never swap the
  // account under an existing session — the page compares the subs.
  if (req.session.user) return res.json(verdict);

  // A sign-in: mint the session, keyed on `sub` exactly like the OAuth path.
  // Regenerate first so a session ID planted before sign-in is not the one
  // that ends up authenticated.
  await promisify(req.session.regenerate.bind(req.session))();
  const account = accountFor(result.sub);
  mergeProfile(account, { email: result.email });
  // Asked, whatever the answer: a decline is not re-prompted at sign-in.
  if (request.credentials.length > 0) account.emailAsked = true;
  rememberReturning(res, result.sub);
  req.session.user = { sub: result.sub, via: "extension", credentials: result.credentials };
  res.json({ ...verdict, redirectTo: "/profile" });
}));

// Verify a presentation against the request this server minted (and has just
// taken from the store), with the cached issuer keys and fact definitions.
async function verifyAgainst(request, presentation) {
  let keys;
  let facts;
  try {
    [keys, facts] = await Promise.all([issuerKeys.keys(), factCatalog.snapshot()]);
  } catch {
    return { ok: false, reason: "ISSUER_KEYS_UNAVAILABLE" };
  }
  return verifyPresentation({ presentation, request, origin: appOrigin, issuerKeys: keys, facts });
}

// ---------------------------------------------------------------------------
// Verification checks — facts beyond "who is signing in".
//
// POST /verify/request mints a request naming the checks the user picked, one
// credential entry per check. POST /verify/submit verifies the presentation
// offline exactly like a sign-in, then reads each check's verdict off the
// verified credentials:
//
//   - verified    — a proof over that fact arrived and verified, with the
//                   requested values disclosed and sufficient assurance.
//   - not_proven  — insufficient assurance or no proof. A user may decline,
//                   lack the credential or lack the predicate (e.g. an age
//                   credential that says over 13 but not over 18). These are
//                   indistinguishable BY DESIGN: never read not_proven as
//                   "false", and there is no way to ask for a negative.
//
// When a session exists the presentation's `sub` must equal the signed-in
// one — otherwise a different One ID is proving facts for this account —
// and passing checks are recorded on the account, where GET /restricted reads
// them. Without a session the verdicts are shown and nothing is kept.
// ---------------------------------------------------------------------------

const optionHelp = "A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off.";

const verifyPage = (req) => {
  const user = req.session.user;
  const verified = user ? { checks: accountFor(user.sub).checks } : null;
  // `/verify?check=age21&check=name` preselects; plain `/verify` starts at 18.
  const asked = [req.query.check ?? "age18"].flat();
  const badge = (id) =>
    verified?.checks?.[id] ? '<span class="badge ok">Verified</span>' : "";
  const entries = Object.entries(VERIFICATION_CHECKS);
  // A single-choice group: checks over one fact, so a request carries one.
  const radioGroup = (group, noneLabel) => {
    const choice = asked.find((id) => VERIFICATION_CHECKS[id]?.group === group) ?? "";
    return [["", noneLabel], ...entries
      .filter(([, check]) => check.group === group)
      .map(([id, check]) => [id, check.label])]
      .map(
        ([id, label]) =>
          `<label><input type="radio" name="${group}" value="${id}" ${choice === id ? "checked" : ""}>
             ${label}${id && verified?.checks?.[id] ? " (verified)" : ""}</label>`,
      )
      .join("");
  };
  const error = req.session.verificationError;
  delete req.session.verificationError;
  const ageRadios = radioGroup("age", "No age check");
  const documentRadios = radioGroup("document", "Nothing from the document");
  const citizenshipBoxes = entries
    .filter(([, check]) => check.group === "citizenship")
    .map(
      ([id, check]) =>
        `<label><input type="checkbox" name="check" value="${id}" ${asked.includes(id) ? "checked" : ""}>
           ${check.short}${verified?.checks?.[id] ? " (verified)" : ""}</label>`,
    )
    .join("");
  const boxes = entries
    .filter(([, check]) => !check.group)
    .map(
      ([id, check]) =>
        `<label class="option">
           <input type="checkbox" name="check" value="${id}" ${asked.includes(id) ? "checked" : ""}>
           <span>${check.label}</span>${badge(id)}
         </label>`,
    )
    .join("");
  return page(
    req,
    "Verify",
    `<a class="back" href="${user ? "/profile" : "/"}">Back</a>
     <h1 class="page-title">Verification checks</h1>
     <p class="lede">Each check is a zero-knowledge proof over a credential an
     Ultidem issuer signed — proof of age, citizenship from a passport chip, a
     document name, an email you proved you control. You approve them in the
     extension; this server verifies offline and learns only what you tick.</p>

     ${user
       ? `<p class="notice ok">Signed in — the proofs must come from this same
          identity. Only passing checks are saved.</p>`
       : `<p class="notice warn">Not signed in — results are shown but not kept.
          <a href="/login">Sign in</a> first to save them to your account.</p>`}

     ${renderOidcVerification(req)}

     <section class="card" style="margin-top:1rem">
       <h2>What should this site verify?</h2>
       <span class="field-label">Age <small>— one threshold per check</small></span>
       <div class="segmented">${ageRadios}</div>
       <span class="field-label">From your identity document <small>— pick one</small></span>
       <div class="segmented">${documentRadios}</div>
       <span class="field-label">Evidence for age, name and date of birth</span>
       <div class="options"><label class="option">
         <input type="checkbox" id="allow-low-age" autocomplete="off" aria-describedby="age-requirement">
         <span>Also accept weaker checks: an age estimate or a physical driving licence</span>
       </label></div>
       <p class="hint" id="age-requirement">${optionHelp}</p>
       <span class="field-label">Citizenship <small>— requires a passport for each country you select</small></span>
       <div class="segmented">${citizenshipBoxes}</div>
       <span class="field-label">Email</span>
       <div class="options">${boxes}</div>
       <div class="actions">
         <button id="verify-run">Verify with the One extension</button>
         <button id="verify-oidc" class="btn-secondary" ${user ? "" : "disabled"}>Verify with the One app (OpenID Connect)</button>
       </div>
       <p class="hint">The first asks the extension in this browser directly and
       verifies the proofs here. The second is standard OpenID Connect: the Sign in
       with One page (scan the QR code with the app, or approve in the extension)
       verifies them and returns <code>verified_claims</code> in a signed ID token.</p>
       <p id="verify-status" data-error="${error ?? ""}" role="status" aria-live="polite"></p>
       <div id="verify-result" aria-live="polite"></div>
     </section>

     <section class="card">
       <h2>Age-gated areas</h2>
       <p class="hint">These areas require a passport or wallet licence. Proving a higher age this way also opens the lower areas.</p>
       ${ageAreaLinks()}
     </section>
     <script src="/age.js"></script><script src="/verify.js"></script>`,
  );
};

app.get("/verify", (req, res) => res.send(verifyPage(req)));

// ---------------------------------------------------------------------------
// The same checks over standard OpenID Connect — OIDC for Identity Assurance.
//
// GET /verify/oidc builds an ordinary authorization request whose `claims`
// parameter asks for `verified_claims`. Ultidem's
// sign-in page takes it from there — the phone app via QR, or the extension —
// verifies the user's proofs itself, and returns a signed ID token carrying
// `verified_claims`. /callback reads them back into the same checks.
//
// The client registration must list the verified claims it may ask for
// (`verified_claims.given_name`, `verified_claims.age_over_18`,
// `verified_claims.nationalities`, …): registration is the ceiling, and the
// `claims` parameter picks what one sign-in asks for.
//
// The provider applies one minimum across verified_claims. Save each
// check's own minimum with this sign-in and enforce it again at callback.
// ---------------------------------------------------------------------------

/** The OIDC `claims` parameter for a set of checks, or null if none needs it. */
function oidcClaimsRequest(minimums) {
  const claims = {};
  const countries = [];
  for (const id of Object.keys(minimums)) {
    const check = VERIFICATION_CHECKS[id];
    if (check.group === "age") claims[`age_over_${check.threshold}`] = null;
    if (check.group === "citizenship") countries.push(check.country);
    if (id === "name" || id === "name_dob") {
      claims.given_name = null;
      claims.family_name = null;
      if (id === "name_dob") claims.birthdate = null;
    }
  }
  if (countries.length > 0) claims.nationalities = { values: countries };
  if (Object.keys(claims).length === 0) return null;
  const verification = { trust_framework: null };
  if (Object.values(minimums).includes("low")) {
    verification.assurance_level = { values: ["low", "substantial", "high"] };
  }
  return { id_token: { verified_claims: { verification, claims } } };
}

function checksFromVerifiedClaims(minimums, verifiedClaims, email) {
  return Object.entries(minimums).map(([id, minimum]) => {
    const check = VERIFICATION_CHECKS[id];
    const proof = id === "email"
      ? (email ? { disclosed: { email } } : null)
      : oidcProof(check, verifiedClaims, minimum);
    return {
      id, label: check.label, status: proof ? "verified" : "not_proven",
      hint: proof ? "" : retryHint(check.group, minimum),
      disclosed: proof?.disclosed ?? null, level: proof?.level, exp: null,
    };
  });
}

app.get("/verify/oidc", route(async (req, res) => {
  if (!req.session.user) return res.redirect("/verify");
  const ids = [...new Set([req.query.check ?? []].flat())].filter((id) => Object.hasOwn(VERIFICATION_CHECKS, id));
  if (ids.length === 0) return res.redirect("/verify");
  for (const group of SINGLE_CHOICE_GROUPS) {
    if (ids.filter((id) => VERIFICATION_CHECKS[id].group === group).length > 1) return res.redirect("/verify");
  }

  const minimums = Object.fromEntries(ids.map(id => {
    const { group } = VERIFICATION_CHECKS[id];
    return [id, oidcMinimum(group, req.query.allowLowAge === "1")];
  }));
  const claimsRequest = oidcClaimsRequest(minimums);
  const codeVerifier = client.randomPKCECodeVerifier();
  const state = client.randomState();
  // The nonce binds the ID token to this authorization request.
  const nonce = client.randomNonce();
  req.session.codeVerifier = codeVerifier;
  req.session.state = state;
  req.session.nonce = nonce;
  req.session.pendingVerification = { minimums, claimsRequest };

  const authUrl = client.buildAuthorizationUrl(config, {
    redirect_uri: redirectUri,
    // A verified email is an ordinary credential-backed claim (scope email);
    // everything else rides the claims parameter.
    scope: ids.includes("email") ? "openid email" : "openid",
    ...(claimsRequest ? { claims: JSON.stringify(claimsRequest) } : {}),
    // Always the full consent ceremony: a remembered, authentication-only
    // approval would carry no verified claims.
    prompt: "consent",
    code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
    code_challenge_method: "S256",
    state,
    nonce,
  });
  res.redirect(authUrl.href);
}));

// The result of a /verify/oidc round trip, shown once on /verify.
function renderOidcVerification(req) {
  const result = req.session.lastVerification;
  if (!result) return "";
  delete req.session.lastVerification;
  const rows = result.checks
    .map((c) => {
      const values = Object.values(c.disclosed ?? {}).filter((v) => typeof v === "string").map(escapeHtml).join(" ");
      return `<li><span>${c.label}${checkEvidence(VERIFICATION_CHECKS[c.id].group, c.level)}${values ? ` <span class="value">${values}</span>` : ""}</span>
        ${c.status === "verified" ? '<span class="badge ok">Verified</span>' : '<span class="badge">not proven</span>'}</li>`;
    })
    .join("");
  const packet = (title, explanation, value) => `<details class="packet">
      <summary>${title}</summary>
      <p class="hint">${explanation}</p>
      <pre>${escapeHtml(JSON.stringify(value, null, 2))}</pre>
    </details>`;
  const proven = result.checks.filter((c) => c.status === "verified");
  const allProven = proven.length === result.checks.length;
  const saved = proven.some(c => c.keptStronger)
    ? "Your account kept the stronger proof already on file."
    : allProven ? "Saved to your account." : "Proven checks were saved to your account.";
  const area = proven.find((c) => hasStrongAssurance(c) && /^age\d+$/.test(c.id));
  return `<section class="card" style="margin-top:1rem">
      <h2>OpenID Connect results</h2>
      <ul class="check-list">${rows}</ul>
      ${!allProven
        ? '<p class="hint">Not proven means the proof was too weak or missing. If it was missing, this site cannot tell why.</p>'
        : ""}
      ${[...new Set(result.checks.map(c => c.hint).filter(Boolean))].map(hint => `<p class="hint">${hint}</p>`).join("")}
      ${area ? `<div class="actions"><a class="btn btn-secondary" href="/restricted/${area.id.slice(3)}">Open the ${area.label.toLowerCase()} area</a></div>` : ""}
      ${proven.length > 0 ? `<p class="notice ok">${saved}</p>` : ""}
      <div class="exchange">
        <span class="field-label">What was exchanged</span>
        ${packet("1. Authorization request — claims parameter",
          "Standard OIDC: this JSON rode the authorization URL as <code>claims</code>, asking for OIDC4IDA verified_claims. Ultidem only releases verified claims the app registered AND this request asked for.",
          result.claimsRequest)}
        ${packet("2. ID token — verified_claims",
          "What came back in the signed ID token (its ML-DSA-87 signature checked with @ultidem/sdk against Ultidem's JWKS). Ultidem verified the zero-knowledge proofs itself; trust_framework says what backs the claims, and assurance_level (on every object) says how strongly — this site checks the minimum for each claim.",
          result.idToken)}
      </div>
    </section>`;
}

app.post("/verify/request", route(async (req, res) => {
  const wanted = Array.isArray(req.body?.checks) ? req.body.checks : [];
  const ids = [...new Set(wanted)].filter((id) => Object.hasOwn(VERIFICATION_CHECKS, id));
  if (ids.length === 0) return res.status(400).json({ error: "no_checks_selected" });
  // One fact may appear once in a request: the age thresholds share one, and so
  // do the two document checks.
  for (const group of SINGLE_CHOICE_GROUPS) {
    if (ids.filter((id) => VERIFICATION_CHECKS[id].group === group).length > 1) {
      return res.status(400).json({ error: `one_${group}_check_per_request` });
    }
  }
  // Each check is one request entry, and one consent row the user reads.
  if (ids.length > MAX_CREDENTIALS_PER_REQUEST) {
    return res.status(400).json({ error: `at_most_${MAX_CREDENTIALS_PER_REQUEST}_checks_at_once` });
  }

  let facts;
  try {
    facts = await factCatalog.snapshot();
  } catch {
    return res.status(503).json({ error: "fact_definitions_unavailable" });
  }

  const credentials = [];
  const unavailable = [];
  for (const id of ids) {
    const check = VERIFICATION_CHECKS[id];
    const entry = requestEntry(facts, check, req.body.allowLowAge === true);
    // No published definition for this fact (e.g. a citizenship nobody issues
    // yet): nothing to ask for. Report it rather than send an empty entry.
    if (entry) credentials.push(entry);
    else unavailable.push(id);
  }
  if (credentials.length === 0) {
    return res.status(422).json({ error: "no_checks_available", unavailable });
  }
  const request = await mintRequest(res, credentials, facts);
  if (request) {
    req.session.verify = request.nonce;
    res.json({ request, unavailable });
  }
}));

app.post("/verify/submit", route(async (req, res) => {
  const { nonce, presentation } = req.body ?? {};
  const request = nonce === req.session.verify && requests.take(nonce);
  if (!request) {
    return res.json({ verified: false, reason: "NONCE_UNKNOWN_OR_REPLAYED" });
  }

  const result = await verifyAgainst(request, presentation);
  if (!result.ok) {
    console.warn(`verification rejected: ${result.reason}`);
    return res.json({ verified: false, reason: result.reason });
  }

  const sessionSub = req.session.user?.sub ?? null;
  if (sessionSub && result.sub !== sessionSub) {
    // A valid presentation — from someone else. Record nothing.
    console.warn("verification rejected: presentation sub is not the signed-in sub");
    return res.json({ verified: false, reason: "SUBJECT_NOT_SIGNED_IN_USER" });
  }

  // The checks this request asked for, recovered from OUR stored copy: an
  // entry names a check when its fact IDs are that check's fact AND it asks
  // for that check's values (the age thresholds share a fact and differ only
  // in the slot). Nothing the page sent decides which checks were run.
  const facts = await factCatalog.snapshot();
  const checks = [];
  for (const [id, check] of Object.entries(VERIFICATION_CHECKS)) {
    const slots = facts.entry(check.fact, check.disclose)?.disclose ?? [];
    const entry = request.credentials.find(
      (e) =>
        e.facts.some((factId) => facts.definition(factId)?.name === check.fact) &&
        e.disclose.length === slots.length &&
        e.disclose.every((slot, i) => slot === slots[i]),
    );
    if (!entry) continue;
    const proven = result.credentials.find(c => entry.facts.includes(c.fact));
    const accepted = acceptsDirectProof(check, entry, facts, proven);
    checks.push({
      id,
      label: check.label,
      evidence: accepted ? checkEvidence(check.group, proven.assuranceLevel, proven.name) : "",
      hint: accepted ? "" : retryHint(check.group, directMinimum(check.group, entry, facts)),
      level: proven?.assuranceLevel,
      status: accepted ? "verified" : "not_proven",
      disclosed: proven ? Object.fromEntries(check.disclose.map(name => [name, proven.disclosed[name]])) : null,
      exp: proven?.exp ?? null,
    });
  }

  console.log("======= One verification checks =======");
  console.log(`sub          : ${result.sub}`);
  if (process.env.DEBUG_CLAIMS === "1") console.log(`assurance    : ${result.assurance}`);
  if (process.env.DEBUG_CLAIMS === "1") for (const c of checks) {
    console.log(`${c.id.padEnd(13)}: ${c.status}${c.disclosed ? ` ${JSON.stringify(c.disclosed)}` : ""}`);
  }
  console.log("===========================================");

  let nameMatchesProfile = null;
  if (sessionSub) {
    const account = accountFor(sessionSub);
    const passed = recordChecks(account, checks);
    mergeProfile(account, { email: passed.email?.disclosed.email });

    // A document name next to the name the user typed into their profile.
    // MRZ names are upper-case and accent-folded, so compare folded.
    const docName = (passed.name ?? passed.name_dob)?.disclosed;
    const { profile } = account;
    if (docName && (profile.given_name || profile.family_name)) {
      nameMatchesProfile =
        foldName(docName.given_name) === foldName(profile.given_name) &&
        foldName(docName.family_name) === foldName(profile.family_name);
    }
  }

  res.json({
    verified: true,
    sub: result.sub,
    recorded: Boolean(sessionSub),
    checks,
    nameMatchesProfile,
    // What the verifier concluded, so the page can show the whole exchange.
    // Nothing here is new to the user: it is their own presentation, read
    // back. Credentials carry the definition's value names, not slot names.
    verification: {
      sub: result.sub,
      assurance: result.assurance,
      credentials: result.credentials,
      omitted: result.omitted,
    },
  });
}));

// Features gated on the age checks, enforced server-side from the account —
// never from anything the page claims. An area requires substantial or high assurance and an age
// threshold at or above its own: over_21 was only issued to someone who is
// also over 18 and 16. Expired checks no longer grant access.
app.get("/restricted", (req, res) => res.redirect("/restricted/18"));

app.get("/restricted/:age(16|18|21)", (req, res) => {
  const threshold = Number(req.params.age);
  const user = req.session.user;
  const checks = user ? accountFor(user.sub).checks : {};
  const candidates = Object.entries(checks).filter(
    ([id, v]) =>
      VERIFICATION_CHECKS[id]?.group === "age" &&
      VERIFICATION_CHECKS[id].threshold >= threshold &&
      v.exp * 1000 > Date.now(),
  );
  const proof = candidates.find(([, v]) => hasStrongAssurance(v));
  const shell = (status, body) =>
    res.status(status).send(
      page(
        req,
        `Over-${threshold} area`,
        `<a class="back" href="${user ? "/profile" : "/"}">Back</a>
         <section class="card gate">${body}</section>
         <section class="card">
           <h2>Age-gated areas</h2>
           ${ageAreaLinks(threshold)}
         </section>`,
      ),
    );
  if (!user || !proof) {
    return shell(
      403,
      `<div class="icon">🔒</div>
       <h1>Over-${threshold} area</h1>
       <p class="hint">${candidates.length
         ? "This area needs stronger proof of age from a passport or wallet licence."
         : user
         ? `This account hasn't proven it is over ${threshold} yet.`
         : `Sign in, then prove you are over ${threshold}.`}</p>
       <div class="actions">
         <a class="btn" href="${user ? `/verify?check=age${threshold}` : "/login"}">${user ? `Prove you're over ${threshold}` : "Sign in"}</a>
       </div>`,
    );
  }
  const [provenId] = proof;
  shell(
    200,
    `<div class="icon">🔓</div>
     <h1>Over-${threshold} area</h1>
     <p><span class="badge ok">Unlocked</span></p>
     <p class="hint">This account proved <code>over_${VERIFICATION_CHECKS[provenId].threshold}</code>
     from an age credential, without sharing a date of birth.</p>`,
  );
});

function ageAreaLinks(current) {
  const links = AGE_THRESHOLDS.map((t) =>
    t === current ? `<strong>Over ${t}</strong>` : `<a href="/restricted/${t}">Over ${t}</a>`,
  ).join("");
  return `<div class="area-links">${links}</div>`;
}

function renderVerifiedSummary(checks) {
  const entries = Object.entries(checks ?? {});
  if (entries.length === 0) {
    return '<p class="hint">Nothing verified yet.</p>';
  }
  const items = entries
    .map(([id, v]) => {
      const values = Object.entries(v.disclosed ?? {})
        .filter(([, value]) => typeof value === "string")
        .map(([, value]) => escapeHtml(value))
        .join(" ");
      return `<li><span>${VERIFICATION_CHECKS[id]?.label ?? id}${checkEvidence(VERIFICATION_CHECKS[id]?.group, v.level)}${values ? ` <span class="value">${values}</span>` : ""}</span>
        <span class="badge ok">Verified</span></li>`;
    })
    .join("");
  return `<ul class="check-list">${items}</ul>`;
}

function foldName(value) {
  return (value ?? "")
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .toUpperCase()
    .replace(/[^A-Z]+/g, " ")
    .trim();
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

// The `name` claim is optional — fall back to composing it, since users may
// share only given_name/family_name (or nothing at all).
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

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = err.status >= 400 && err.status < 500 ? err.status : 500;
  res.status(status).type("text").send("Request failed");
});

app.listen(port, "0.0.0.0", () => {
  console.log(`Sign in with One Express example: ${appBaseUrl}`);
  console.log(`Registered redirect URI must be: ${redirectUri}`);
});
