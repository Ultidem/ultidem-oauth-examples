/**
 * The conformance suite: ONE list of end-to-end tests that every "Sign in with
 * One" example must pass, whatever language it is written in.
 *
 * Every example teaches the same two sign-in paths, so every example is held
 * to the same behaviour. The suite runs the example against:
 *
 *   - a stand-in IdP: discovery, /authorize (approves at once), the token
 *     endpoint (checks client authentication, the redirect URI and the PKCE
 *     verifier, and redeems a code once), a read-once userinfo endpoint, an
 *     ML-DSA-87 JWKS, client bindings and the credential issuer keys. It signs
 *     ID tokens exactly as oauth.ultidem.com does (jws-1), and on
 *     demand signs a bad one;
 *   - the real verifier sidecar (which the non-Node examples call);
 *   - headless Chromium for both sign-in buttons, with a test holder from
 *     the public SDK's testkit answering the extension bridge.
 *
 * See README.md for the contract covered by TESTS below.
 *
 * Usage (after `npm install` here, in verifier-sidecar/ and in the example):
 *   node run.mjs <example> [--build] [--headed]
 *   node run.mjs all [--build]
 * Exits non-zero when any test fails. Nothing leaves loopback.
 */
import { installCleanup, startServer, stopApp, until, waitForHttp } from "./lifecycle.mjs";
import { checkPrivateFiles } from "./private-files.mjs";
import { deepStrictEqual } from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { createServer, get } from "node:http";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import {
  PRESENTATION_VERSION,
  computeFactId,
  monthNumber,
  validatePresentationRequest,
} from "@ultidem/sdk/credentials";
import {
  beginIssuance,
  buildPresentation,
  completeIssuance,
  establishPredicates,
  generateNymSecret,
} from "@ultidem/sdk/credentials/protocol";
import { createTestClientBindingIssuer, createTestIssuer } from "@ultidem/sdk/credentials/issuer-testkit";
import { JWS_1_ALG, generateJwsKeyPair, jwsPublicJwk, signJws } from "@ultidem/sdk/suite";
import { completenessErrors } from "./completeness.mjs";
import { usPassport, physicalLicence } from "./document-evidence.mjs";
import { EXAMPLES } from "./examples.mjs";

const retryHint = "If you have an age estimate or a scanned driving licence, turn on “Also accept weaker checks” and try again.";
const citizenshipHint = "Citizenship needs a passport scanned in the One app and matched to your face.";

const TESTS = [
  "startup.secret",
  "http.secure-cookies",
  "catalogue.bounds",
  "http.private-files",
  "http.bad-posts",
  "oidc.capacity",
  "oidc.provider-error",
  "oidc.escaped-claims",
  "oidc.cookies",
  "oidc.private-logs",
  "presentation.browser",
  "presentation.json",
  "presentation.cookies",
  "presentation.assurance",
  "age.signed-out", "age.profile", "age.oidc", "age.direct", "age.wrong-sub", "age.callback", "age.expiry",
  "presentation.capacity",
  "startup.insecure-base-url",
  "home.button",
  "home.inline",
  "oidc.authorize",
  "oidc.sign-in",
  "oidc.claims",
  "oidc.sign-out",
  "oidc.refuse-state",
  "oidc.refuse-signature",
  "oidc.refuse-unsigned",
  "oidc.refuse-audience",
  "oidc.refuse-issuer",
  "oidc.refuse-expired",
  "oidc.userinfo-subject",
  "oidc.userinfo-empty",
  "oidc.userinfo-status",
  "oidc.refuse-nonce",
  "oidc.refuse-foreign-callback",
  "presentation.button",
  "presentation.no-extension",
  "presentation.request",
  "presentation.verify",
  "presentation.replay",
  "presentation.declined",
  "presentation.refuse-tampered",
];

const CONFIRMATION_TESTS = [
  "confirm.same",
  "confirm.different",
  "confirm.refuse-state",
  "confirm.refuse-nonce",
  "confirm.signed-out",
  "confirm.provider-error",
  "confirm.abandoned",
];

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");

// --- arguments -----------------------------------------------------------------
const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith("--")));
const names = args.filter((a) => !a.startsWith("--"));
const selected = names.includes("all") ? Object.keys(EXAMPLES) : names;
if (!selected.length || selected.some((n) => !EXAMPLES[n])) {
  console.error(`usage: node run.mjs <example…|all> [--build] [--headed]\nexamples: ${Object.keys(EXAMPLES).join(", ")}`);
  process.exit(2);
}

installCleanup();

const listen = (server) => new Promise((ok) => server.listen(0, "127.0.0.1", () => ok(server.address().port)));
const b64url = (input) => Buffer.from(input).toString("base64url");
const s256 = (verifier) => createHash("sha256").update(verifier).digest("base64url");

// --- test issuers, fact catalogue, holder (as the extension would hold them) ---
const now = () => Math.floor(Date.now() / 1000);
const window = { notBefore: now() - 3600, notAfter: now() + 30 * 86400 };
// Shaped like the published definitions (one.ultidem.com/api/credentials/facts).
const DEFINITIONS = {
  email: {
    v: 1, name: "email", shape: "f1",
    values: [{ name: "email", encoding: "utf8", disclosure: "request", kind: "value" }],
    expGrid: "month-end-next", validityDays: 30,
    consent: { label: "Verified email address", description: "An email address you have proven you control." },
  },
  age: {
    v: 1, name: "age", shape: "f16",
    values: ["over_13", "over_16", "over_18", "over_21"].map((name) => ({ name, encoding: "u64", disclosure: "request", kind: "predicate" }))
      .concat({ name: "assurance", encoding: "u64", disclosure: "always", kind: "value" }),
    expGrid: "year-end-plus-5", validityDays: 1825,
    consent: { label: "Age", description: "That you are older than a threshold." },
  },
};
DEFINITIONS.age_low = { ...DEFINITIONS.age, name: "age_low" };
DEFINITIONS.age_estimate = {
  ...DEFINITIONS.age, name: "age_estimate", validityDays: 90,
  values: [...DEFINITIONS.age.values.slice(0, 4),
    { name: "estimator", encoding: "utf8", disclosure: "always", kind: "value" }],
};
DEFINITIONS.document_identity = {
  v: 1, name: "document_identity", shape: "f4",
  values: ["given_name", "family_name", "birthdate"].map(name =>
    ({ name, encoding: "utf8", disclosure: "request", kind: "value" })).concat(DEFINITIONS.age.values[4]),
  expGrid: "year-end-plus-1", validityDays: 365,
  consent: { label: "Name and date of birth", description: "From an identity document." },
};
DEFINITIONS.document_identity_low = { ...DEFINITIONS.document_identity, name: "document_identity_low" };
DEFINITIONS.citizen_us = {
  v: 1, name: "citizen_us", shape: "f1",
  values: [{ name: "citizen", encoding: "u64", disclosure: "request", kind: "predicate" }],
  expGrid: "year-end-plus-1", validityDays: 365,
  consent: { label: "US citizen", description: "United States citizenship." },
};
const factIds = {};
const catalogue = [];
for (const [name, definition] of Object.entries(DEFINITIONS)) {
  factIds[name] = await computeFactId(definition);
  catalogue.push({ factId: factIds[name], definition });
}
const { factSnapshotFrom } = await import(join(root, "verifier-sidecar", "ultidem-verify.js"));
const { resolver } = await factSnapshotFrom(catalogue);

const identityIssuer = await createTestIssuer({
  issuer: "ultidem-identity", kid: "test-identity", facts: ["identity:core"],
  seed: new Uint8Array(32).fill(1), resolver, ...window,
});
const factIssuer = await createTestIssuer({
  issuer: "ultidem-email", kid: "test-facts", facts: [factIds.email],
  definitions: { [factIds.email]: DEFINITIONS.email },
  seed: new Uint8Array(32).fill(2), resolver, ...window,
});
const documentIssuer = await createTestIssuer({
  issuer: "ultidem-document", kid: "test-passport",
  facts: [factIds.age, factIds.document_identity, factIds.citizen_us],
  definitions: { [factIds.age]: DEFINITIONS.age, [factIds.document_identity]: DEFINITIONS.document_identity,
    [factIds.citizen_us]: DEFINITIONS.citizen_us },
  seed: new Uint8Array(32).fill(3), resolver, ...window,
});
const licenceIssuer = await createTestIssuer({
  issuer: "ultidem-document-low", kid: "test-licence", facts: [factIds.document_identity_low],
  definitions: { [factIds.document_identity_low]: DEFINITIONS.document_identity_low },
  seed: new Uint8Array(32).fill(5), resolver, ...window,
});
const estimateIssuer = await createTestIssuer({
  issuer: "ultidem-age", kid: "test-estimate", facts: [factIds.age_estimate],
  definitions: { [factIds.age_estimate]: DEFINITIONS.age_estimate },
  seed: new Uint8Array(32).fill(4), resolver, ...window,
});
const issuerKeysDocument = {
  v: PRESENTATION_VERSION, ciphersuite: "BLS12-381-SHA-256", signerNymEntropy: "1", pseudonymDst: "ULTIDEM-NYM-V1",
  keys: [identityIssuer.record, factIssuer.record, documentIssuer.record, estimateIssuer.record, licenceIssuer.record],
};
const work = await mkdtemp(join(tmpdir(), "ultidem-conformance-"));
const keysFile = join(work, "issuers.json");
await writeFile(keysFile, JSON.stringify(issuerKeysDocument));
const factsFile = join(work, "facts.json");
await writeFile(factsFile, JSON.stringify({ facts: catalogue }));

const nymSecret = generateNymSecret();
const held = [];
const ages = [];
const documents = new Map();
const identityFields = { v1: "ADA", v2: "LOVELACE", v3: "1815-12-10", verified_at: monthNumber(now()) };
for (const [issuer, fact, established] of [
  [identityIssuer, "identity:core", { sidc: "test-sidc", assurance: 1 }],
  [factIssuer, factIds.email, { v1: "ada@example.com", verified_at: monthNumber(now()) }],
  [documentIssuer, factIds.document_identity, { ...identityFields, v4: usPassport }],
  [licenceIssuer, factIds.document_identity_low, { ...identityFields, v4: physicalLicence }],
  [documentIssuer, factIds.citizen_us, {
    ...establishPredicates(DEFINITIONS.citizen_us, ["citizen"]), verified_at: monthNumber(now()),
  }],
  ...[3, usPassport].map(v5 => [documentIssuer, factIds.age, {
    ...establishPredicates(DEFINITIONS.age, ["over_13", "over_16", "over_18"]), v5, verified_at: monthNumber(now()),
  }]),
  [estimateIssuer, factIds.age_estimate, {
    ...establishPredicates(DEFINITIONS.age_estimate, ["over_18"]), v5: "test@1", verified_at: monthNumber(now()),
  }],
]) {
  const pending = await beginIssuance({ s: nymSecret, fact });
  const response = await issuer.issue({ request: pending.request, established, iat: now() });
  const done = await completeIssuance({ s: nymSecret, pending, response, resolver, issuerPublicKey: issuer.keyPair.publicKey });
  if (!done.ok) throw new Error(`test holder issuance: ${done.reason}`);
  if (fact === factIds.age || fact === factIds.age_estimate) ages.push(done.credential);
  else if (issuer === identityIssuer || issuer === factIssuer) held.push(done.credential);
  else documents.set(fact, done.credential);
}

// --- the stand-in IdP --------------------------------------------------------------
const clientId = "cli_conformance";
const clientSecret = "conformance-secret";
const tokenKey = generateJwsKeyPair();
const strangerKey = generateJwsKeyPair();
const idpServer = createServer();
const idpPort = await listen(idpServer);
const issuerUri = `http://127.0.0.1:${idpPort}`;
// Keep runner-owned sidecar reads out of the app's count, even during startup.
const sidecarFactsUrl = `${issuerUri}/api/credentials/facts?sidecar=${randomUUID()}`;
const bindingIssuer = await createTestClientBindingIssuer(issuerUri);
const idp = {
  appOrigin: "",
  /** What the next /authorize hands out: { sub, email, mode, tamperState }. */
  next: null,
  authorizations: [],
  codes: new Map(),
  tokenCalls: [],
  userinfoCalls: 0,
  bindingFetches: 0,
  catalogueFetches: 0,
  reset() {
    this.next = null;
    this.authorizations = [];
    this.tokenCalls = [];
    this.userinfoCalls = 0;
  },
};
const picture = "https://example.invalid/private-portrait.png";
const hostileName = `Ada-PrivateTestName "' </pre><img src=x onerror=window.injected=1>`;
const accessTokens = new Map();

function signIdToken(claims, mode) {
  const header = { alg: JWS_1_ALG, typ: "JWT", kid: tokenKey.kid };
  if (mode === "unsigned") {
    return `${b64url(JSON.stringify({ alg: "none", typ: "JWT" }))}.${b64url(JSON.stringify(claims))}.`;
  }
  const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
  // "bad-signature": a real ML-DSA-87 signature, by a key the JWKS does not hold,
  // under the published key's kid. Only a signature check catches it.
  const key = mode === "bad-signature" ? strangerKey : tokenKey;
  return `${input}.${signJws(key.secretKey, input)}`;
}

function clientAuthenticated(req, form) {
  const basic = req.headers.authorization;
  if (basic?.startsWith("Basic ")) {
    const [id, secret] = Buffer.from(basic.slice(6), "base64").toString().split(":").map(decodeURIComponent);
    return id === clientId && secret === clientSecret;
  }
  return form.get("client_id") === clientId && form.get("client_secret") === clientSecret;
}

const readBody = (req) => new Promise((ok) => {
  let body = "";
  req.on("data", (c) => { body += c; });
  req.on("end", () => ok(body));
});

idpServer.on("request", async (req, res) => {
  const url = new URL(req.url, issuerUri);
  const json = (status, body, headers = {}) => {
    res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", ...headers });
    res.end(JSON.stringify(body));
  };
  try {
    switch (url.pathname) {
      case "/.well-known/openid-configuration":
        return json(200, {
          issuer: issuerUri,
          authorization_endpoint: `${issuerUri}/authorize`,
          token_endpoint: `${issuerUri}/api/oauth/token`,
          userinfo_endpoint: `${issuerUri}/api/oauth/userinfo`,
          jwks_uri: `${issuerUri}/.well-known/jwks.json`,
          end_session_endpoint: `${issuerUri}/logout`,
          response_types_supported: ["code"],
          subject_types_supported: ["pairwise"],
          id_token_signing_alg_values_supported: [JWS_1_ALG],
          scopes_supported: ["openid", "email", "profile"],
          claims_supported: ["sub", "email", "name"],
          token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
          code_challenge_methods_supported: ["S256"],
          grant_types_supported: ["authorization_code"],
        });
      case "/.well-known/jwks.json":
        return json(200, { keys: [jwsPublicJwk(tokenKey.publicKey), ...bindingIssuer.jwks.keys] });
      case "/.well-known/ultidem-credential-issuers":
        return json(200, issuerKeysDocument);
      case "/api/credentials/facts":
        if (url.href !== sidecarFactsUrl) idp.catalogueFetches++;
        if (idp.fault === "large") return json(200, { facts: catalogue, padding: "x".repeat(2 ** 20) });
        if (idp.fault === "slow") {
          res.writeHead(200, { "content-type": "application/json" });
          res.write(" ");
          return; // The caller must stop reading.
        }
        return json(200, { facts: catalogue });
      case "/api/oauth/client-binding": {
        const expected = `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString("base64")}`;
        if (req.headers.authorization !== expected) return json(401, { error: "invalid_client" });
        idp.bindingFetches += 1;
        return json(200, { binding: await bindingIssuer.mint({ clientId, origins: [idp.appOrigin], exp: now() + 86400 }) });
      }
      case "/authorize": {
        const params = Object.fromEntries(url.searchParams);
        idp.authorizations.push(params);
        const plan = idp.next ?? { sub: `sub-${randomUUID()}`, email: "ada@example.com", mode: "ok" };
        await plan.beforeCallback?.();
        if (params.client_id !== clientId || !params.redirect_uri) return json(400, { error: "invalid_request" });
        if (plan.deny) {
          // The user said no: what an app sees when its own page starts a sign-in
          // the suite did not ask for (a protected page's challenge).
          const back = new URL(params.redirect_uri);
          back.searchParams.set("error", "access_denied");
          if (params.state !== undefined) back.searchParams.set("state", params.state);
          res.writeHead(302, { location: back.href });
          return res.end();
        }
        const code = randomBytes(24).toString("base64url");
        idp.codes.set(code, { params, plan, redeemed: false });
        const back = new URL(params.redirect_uri);
        back.searchParams.set("code", code);
        if (plan.callbackLowAge) back.searchParams.set("allowLowAge", plan.callbackLowAge);
        if (params.state !== undefined) back.searchParams.set("state", plan.tamperState ? `${params.state}x` : params.state);
        back.searchParams.set("iss", issuerUri);
        if (plan.capture) {
          // Keep the callback instead of following it: an attacker's own sign-in,
          // to be opened in someone else's browser.
          idp.captured = back.href;
          res.writeHead(200, { "content-type": "text/html" });
          return res.end("<p>captured</p>");
        }
        res.writeHead(302, { location: back.href });
        return res.end();
      }
      case "/api/oauth/token": {
        if (req.method !== "POST") return json(405, { error: "invalid_request" });
        const form = new URLSearchParams(await readBody(req));
        const call = { form: Object.fromEntries(form), basic: Boolean(req.headers.authorization?.startsWith("Basic ")) };
        idp.tokenCalls.push(call);
        if (!clientAuthenticated(req, form)) return json(401, { error: "invalid_client" });
        if (form.get("grant_type") !== "authorization_code") return json(400, { error: "unsupported_grant_type" });
        const entry = idp.codes.get(form.get("code") ?? "");
        if (!entry || entry.redeemed) return json(400, { error: "invalid_grant", error_description: "unknown or used code" });
        entry.redeemed = true;
        if (form.get("redirect_uri") !== entry.params.redirect_uri) {
          return json(400, { error: "invalid_grant", error_description: "redirect_uri does not match the authorization request" });
        }
        const verifier = form.get("code_verifier") ?? "";
        if (entry.params.code_challenge_method !== "S256" || s256(verifier) !== entry.params.code_challenge) {
          call.pkceFailed = true;
          return json(400, { error: "invalid_grant", error_description: "PKCE verifier does not match" });
        }
        const { plan, params } = entry;
        const t = now();
        const claims = {
          iss: plan.mode === "wrong-issuer" ? "https://idp.attacker.example" : issuerUri,
          sub: plan.sub,
          aud: plan.mode === "wrong-audience" ? "cli_someone_else" : clientId,
          iat: plan.mode === "expired" ? t - 7200 : t,
          exp: plan.mode === "expired" ? t - 3600 : t + (plan.lifetime ?? 600),
          ...(plan.level ? { verified_claims: {
            verification: { assurance_level: plan.level }, claims: { age_over_18: true, ...plan.extraClaims },
          } } : {}),
          name: hostileName, picture,
          email: plan.email,
          email_verified: true,
          ...(params.nonce ? { nonce: plan.mode === "wrong-nonce" ? `${params.nonce}x` : params.nonce } : {}),
        };
        if (plan.lifetime) plan.expiresAt = claims.exp;
        const accessToken = randomBytes(32).toString("base64url");
        accessTokens.set(accessToken, { sub: plan.sub, email: plan.email, mode: plan.mode });
        return json(200, {
          access_token: accessToken,
          token_type: "Bearer",
          expires_in: 600,
          scope: params.scope ?? "openid",
          id_token: signIdToken(claims, plan.mode),
        });
      }
      case "/api/oauth/userinfo": {
        idp.userinfoCalls += 1;
        const token = req.headers.authorization?.replace(/^Bearer\s+/iu, "");
        const grant = token && accessTokens.get(token);
        // Read-once, like oauth.ultidem.com.
        if (!grant) return json(401, { error: "invalid_token" }, { "www-authenticate": 'Bearer error="invalid_token"' });
        accessTokens.delete(token);
        const sub = grant.mode === "wrong-userinfo" ? grant.sub + "-other" : grant.mode === "empty-userinfo" ? "" : grant.sub;
        return json(grant.mode === "failed-userinfo" ? 503 : 200, { sub, name: hostileName, picture, email: grant.email, email_verified: true });
      }
      default:
        return json(404, { error: "not_found" });
    }
  } catch (error) {
    console.error("stand-in IdP:", error);
    return json(500, { error: "server_error" });
  }
});

// --- the verifier sidecar ----------------------------------------------------------
// One sidecar serves the whole run. Use the first example's slot so disjoint
// runs can coexist. Apps, verifiers and cold probes use 4xxx, 14xxx and 24xxx.
const sidecarPort = EXAMPLES[selected[0]].port + 10_000;
const verifierUrl = `http://127.0.0.1:${sidecarPort}`;
const sidecar = await startServer(process.execPath, ["server.js"], {
  verbose: flags.has("--verbose"),
  cwd: join(root, "verifier-sidecar"),
  env: { ...process.env, PORT: String(sidecarPort), HOST: "127.0.0.1", ULTIDEM_ISSUER_URI: issuerUri,
    ULTIDEM_ISSUER_KEYS_FILE: keysFile, ULTIDEM_FACTS_FILE: factsFile, ULTIDEM_FACTS_URL: sidecarFactsUrl },
});
try {
  await waitForHttp(`${verifierUrl}/healthz`, 20_000, sidecar);
} catch (error) {
  await stopApp(sidecar);
  throw error;
}

// --- running one example -----------------------------------------------------------
function appEnv(example, baseUrl) {
  return {
    ...process.env,
    PORT: String(example.port),
    APP_BASE_URL: baseUrl,
    ULTIDEM_ISSUER_URI: issuerUri,
    ULTIDEM_CLIENT_ID: clientId,
    ULTIDEM_CLIENT_SECRET: clientSecret,
    ULTIDEM_FACTS_URL: `${issuerUri}/api/credentials/facts`,
    ULTIDEM_VERIFIER_URL: verifierUrl,
    SESSION_SECRET: "conformance-session-secret-conformance-session-secret-0123456789",
    // Auth.js reads its own names.
    AUTH_SECRET: "conformance-session-secret-conformance-session-secret-0123456789",
    AUTH_URL: baseUrl,
    AUTH_TRUST_HOST: "true",
  };
}

function run(cmd, argv, cwd) {
  return new Promise((ok, fail) => {
    const child = spawn(cmd, argv, { cwd, stdio: "inherit" });
    child.on("exit", (code) => (code === 0 ? ok() : fail(new Error(`${[cmd, ...argv].join(" ")} exited ${code}`))));
  });
}

async function startApp(name, example, baseUrl, overrides = {}) {
  const [cmd, ...argv] = example.start;
  return startServer(cmd, argv, {
    verbose: flags.has("--verbose"),
    cwd: join(root, name),
    env: { ...appEnv(example, baseUrl), DEBUG_CLAIMS: "", ...overrides },
  });
}

const browser = await chromium.launch({
  headless: !flags.has("--headed"),
  ...(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {}),
});

async function suiteFor(name, results) {
  const example = EXAMPLES[name];
  const { identityOnly } = example;
  const initialFetches = idp.catalogueFetches;
  const appOrigin = `http://localhost:${example.port}`;
  idp.appOrigin = appOrigin;
  const callbackPath = example.callback ?? "/callback";
  const record = (test, error) => {
    results.push({ test, ok: !error, detail: error?.message });
    console.log(`  ${error ? "FAIL" : "ok  "} ${test}${error ? `: ${error.message}` : ""}`);
  };
  const check = async (test, body) => {
    idp.reset();
    try {
      await body();
      record(test);
    } catch (error) {
      record(test, error);
    }
  };
  const expect = (condition, message) => { if (!condition) throw new Error(message); };

  console.log(`\n${name} (${appOrigin})`);
  if (flags.has("--build") && example.build) {
    const [cmd, ...argv] = example.build;
    await run(cmd, argv, join(root, name));
  }
  const readyMs = (example.readyTimeout ?? 120) * 1000;

  // startup.insecure-base-url
  await check("startup.insecure-base-url", async () => {
    const child = await startApp(name, example, `http://example.com:${example.port}`);
    try {
      if (example.perRequest) {
        // PHP refuses the configuration on each request instead of at boot.
        const answer = await waitForHttp(appOrigin, readyMs, child, { anyStatus: true });
        expect(answer.status >= 500, `"/" answered ${answer.status} on APP_BASE_URL=http://example.com (it must refuse plain http off loopback)`);
        expect(answer.text.includes("APP_BASE_URL"), `the 5xx does not say why: ${answer.text.slice(0, 200)}`);
        return;
      }
      const up = await waitForHttp(appOrigin, readyMs, child, { expectExit: true });
      expect(!up && child.exitCode !== null, `started anyway on APP_BASE_URL=http://example.com (it must refuse plain http off loopback)`);
    } finally { await stopApp(child); }
  });

  await check("startup.secret", async () => {
    // Framework-managed keys and opaque random IDs have no configured secret.
    if (!example.secret) {
      const template = await readFile(join(root, name, ".env.example"), "utf8");
      expect(!/^(?:SESSION|AUTH)_SECRET=/m.test(template), "configured secret missing from startup checks");
      return;
    }
    const template = await readFile(join(root, name, ".env.example"), "utf8");
    const placeholder = template.match(new RegExp("^" + example.secret + "=(.+)$", "m"))?.[1].trim();
    expect(placeholder, "missing secret placeholder");
    for (const value of [undefined, placeholder]) {
      const child = await startApp(name, example, appOrigin, { [example.secret]: value });
      try {
        const up = await waitForHttp(appOrigin, readyMs, child, { expectExit: true });
        expect(!up && child.exitCode !== null && child.output.includes(example.secret),
          `expected startup refusal naming ${example.secret} for ${value}`);
      } finally { await stopApp(child); }
    }
  });

  // Use a cold catalogue for each app, including those using the sidecar.
  const coldPort = example.port + 20_000;
  const coldUrl = `http://127.0.0.1:${coldPort}`;
  idp.fault = "large";
  const cold = await startServer(process.execPath, ["server.js"], {
    verbose: flags.has("--verbose"),
    cwd: join(root, "verifier-sidecar"),
    env: { ...appEnv(example, appOrigin), PORT: String(coldPort), HOST: "127.0.0.1",
      ULTIDEM_FACTS_URL: sidecarFactsUrl, ULTIDEM_FACTS_FILE: undefined, ULTIDEM_ISSUER_KEYS_FILE: keysFile },
  });
  await check("catalogue.bounds", async () => {
    let probe;
    try {
      probe = await startApp(name, example, appOrigin, { ULTIDEM_VERIFIER_URL: coldUrl });
      expect(await waitForHttp(coldUrl, readyMs, cold), "catalogue sidecar failed");
      expect(await waitForHttp(appOrigin, readyMs, probe), "app failed");
      for (const fault of ["large", "slow"]) {
        idp.fault = fault;
        const res = await fetch(appOrigin + "/signin/request", {
          method: "POST", headers: { "content-type": "application/json" }, body: "{}", signal: AbortSignal.timeout(9000),
        });
        if (identityOnly) {
          expect(res.ok, `${fault} catalogue blocked sign-in`);
          deepStrictEqual((await res.json()).request.credentials, []);
          expect(idp.catalogueFetches === initialFetches, "fetched unused fact definitions");
        } else expect(res.status === 503, `${fault} catalogue: HTTP ${res.status}`);
      }
      idp.fault = null;
      const retry = await fetch(appOrigin + "/signin/request", {
        method: "POST", headers: { "content-type": "application/json" }, body: "{}",
      });
      expect(retry.ok, "catalogue did not recover");
    } finally {
      idp.fault = null;
      await Promise.all([stopApp(cold), stopApp(probe)]);
    }
  });

  await check("http.secure-cookies", async () => {
    // Simulate TLS termination. The public URL stays HTTPS, even on loopback.
    idp.appOrigin = appOrigin.replace("http:", "https:");
    let child;
    try {
      child = await startApp(name, example, idp.appOrigin);
      expect(await waitForHttp(appOrigin, readyMs, child), "HTTPS configuration did not start");
      const res = await fetch(appOrigin + "/signin/request", {
        method: "POST", body: "{}", headers: { "content-type": "application/json", "x-forwarded-proto": "https" },
      });
      const cookies = res.headers.getSetCookie();
      expect(res.ok && cookies.length, `no HTTPS cookie (HTTP ${res.status})`);
      if (example.session) {
        const login = await fetch(appOrigin + (example.login ?? "/login"), {
          redirect: "manual", headers: { "x-forwarded-proto": "https", "sec-fetch-site": "same-origin" },
        });
        const transaction = login.headers.getSetCookie();
        expect(transaction.length, "no login transaction cookie");
        cookies.push(...transaction);
      }
      for (const line of cookies) {
        expect(/; *Secure\b/i.test(line) && /; *HttpOnly\b/i.test(line) && /; *SameSite=Lax/i.test(line),
          "HTTPS cookie lacks Secure, HttpOnly or SameSite=Lax");
      }
    } finally {
      idp.appOrigin = appOrigin;
      await stopApp(child);
    }
  });

  const app = await startApp(name, example, appOrigin, identityOnly ? { DEBUG_CLAIMS: "1" } : {});
  try {
    await waitForHttp(appOrigin, readyMs, app);
  } catch (error) {
    record("app.start", error);
    await stopApp(app);
    return;
  }

  await check("http.private-files", async () => {
    if (example.enforceHost) {
      const status = await new Promise((resolve, reject) => {
        get(appOrigin, { headers: { host: "foreign.invalid" } }, res => {
          res.resume();
          resolve(res.statusCode);
        }).on("error", reject);
      });
      expect(status === 400, "accepted a foreign Host");
    }
    await checkPrivateFiles(appOrigin, example.source);
  });

  await check("http.bad-posts", async () => {
    const routes = ["/signin/request", "/signin/verify", ...(example.extraPosts ?? [])];
    routes.push(example.logout ?? "/logout");
    if (example.logoutAction) routes.push(example.logoutAction);
    for (const path of routes) {
      for (const body of ["{", "[]", "null", "[".repeat(2000) + "]".repeat(2000), "{}"]) {
        const headers = { "content-type": "application/json", cookie: "stray=%" };
        const res = await fetch(appOrigin + path, { method: "POST", headers, body, redirect: "manual" });
        expect(res.status < 500, `${path}: HTTP ${res.status}`);
        if (path === "/signin/request" && body === "{}") expect(res.ok, "stray cookie blocked sign-in");
        else if (body !== "{}" && path.startsWith("/signin/")) expect(res.status >= 400, `${path} accepted invalid input`);
        expect((await fetch(appOrigin, { headers: { cookie: "stray=%" } })).ok, "home unavailable after invalid POST");
      }
    }
  });

  const fresh = async () => {
    const context = await browser.newContext();
    const page = await context.newPage();
    return { context, page };
  };
  const bodyText = async (page) => (await page.locator("body").innerText({ timeout: 5000 }).catch(() => "")) ?? "";
  const spa = example.extraPosts?.includes("/token");
  const waitForPost = (page, path) => page.waitForResponse(response =>
    response.request().method() === "POST" && response.url() === appOrigin + path);

  // A handoff may start after click returns, visit an intermediate login page,
  // and finish at the same URL. Wait for the document loaded after /authorize.
  async function clickForAuthorization(page, control) {
    const before = idp.authorizations.length;
    await Promise.all([
      page.waitForEvent("load", { predicate: () => idp.authorizations.length > before, timeout: 10_000 }),
      control.click({ timeout: 10_000 }),
    ]);
  }

  async function waitForSpaCallback(page) {
    // The SPA exchanges the code in the background after /callback loads.
    await page.getByText("Sign-in failed", { exact: true })
      .or(page.getByRole("button", { name: /log ?out|sign ?out/iu })).first().waitFor();
  }

  /** Whether `path` shows `sub`. Any sign-in the page starts on its own is turned away. */
  async function shows(page, path, sub) {
    idp.next = { deny: true };
    try {
      await page.goto(`${appOrigin}${path}`);
    } catch {
      // An error status or an aborted navigation: whatever is on screen is what counts.
    }
    if (spa && path === "/") {
      await page.locator(".one-signin:visible").or(page.getByRole("button", { name: /log ?out|sign ?out/iu })).first().waitFor();
    }
    return (await bodyText(page)).includes(sub);
  }

  /** Click the standard button and follow the redirects back. */
  async function redirectSignIn(page, plan) {
    idp.next = plan;
    await page.goto(`${appOrigin}/`);
    const button = page.locator(".one-signin").first();
    await clickForAuthorization(page, button);
    if (spa && !plan.capture) await waitForSpaCallback(page);
    return bodyText(page);
  }

  // home.button
  await check("home.button", async () => {
    const { context, page } = await fresh();
    try {
      await page.goto(`${appOrigin}/`);
      const button = page.locator(".one-signin").first();
      await button.waitFor();
      expect(await button.count() > 0, `no .one-signin button on "/"`);
      expect(/sign in with one/iu.test(await button.innerText()), `the button reads "${await button.innerText()}"`);
    } finally { await context.close(); }
  });

  // home.inline
  await check("home.inline", async () => {
    // A large, mouse-driven screen: where the portal is offered at all.
    const context = await browser.newContext({ viewport: { width: 1600, height: 1000 } });
    const page = await context.newPage();
    try {
      idp.next = { deny: true }; // what starts in the frame is turned away: this test signs no one in
      await page.goto(`${appOrigin}/`);
      await page.locator("[data-one-signin][issuer]").first().waitFor({ state: "attached" });
      const root = page.locator("[data-one-signin]").first();
      expect(await root.count() > 0, `no [data-one-signin] around the button on "/"`);
      const link = root.locator("a.one-signin").first();
      expect(await link.count() > 0, "the button in [data-one-signin] is not a link (a.one-signin): the portal frames a link's href");
      const issuer = await root.getAttribute("issuer");
      expect(issuer === new URL(issuerUri).origin, `[data-one-signin] issuer="${issuer}", want the configured provider's origin ${new URL(issuerUri).origin}`);
      await page.waitForSelector("[data-one-signin] .one-open-mode", { timeout: 10_000 }).catch(() => {});
      expect(await root.locator(".one-open-mode").count() > 0, "no Redirect/Inline switch: is /one-signin-inline.js served and loaded?");
      expect((await root.getAttribute("transition")) === "handoff", `the default is transition="${await root.getAttribute("transition")}", want handoff (Redirect)`);
      expect(/verified/iu.test(await root.innerText()), "no note that Inline needs a verified domain");
      const href = await link.evaluate((a) => a.href);
      expect(new URL(href).origin === appOrigin, `the button goes to ${href}, not to this app's own sign-in route`);
      await root.getByText("Inline", { exact: true }).click();
      expect((await root.getAttribute("transition")) === "portal", "choosing Inline did not set transition=\"portal\"");
      await Promise.all([
        page.waitForResponse(res => {
          const url = new URL(res.url());
          return url.origin === issuerUri && url.pathname === "/authorize" && res.frame() !== page.mainFrame();
        }, { timeout: 10_000 }),
        link.click(),
      ]);
      // Attached, not visible: the hole shows the frame only once the provider
      // says it is ready, and the stand-in provider never does.
      const frame = await page.waitForSelector("iframe", { state: "attached", timeout: 5_000 }).catch(() => null);
      expect(frame, "choosing Inline and pressing the button opened no frame");
      const src = await frame.getAttribute("src");
      expect(new URL(src, appOrigin).href === href, `the frame loads ${src}, want the button's ${href}`);
      expect(idp.authorizations.length > 0, "the sign-in route, loaded in the frame, never sent the browser to /authorize");
      await page.reload();
      await page.locator("[data-one-signin] .one-open-mode").first().waitFor({ state: "attached" });
      expect((await page.locator("[data-one-signin]").first().getAttribute("transition")) === "portal", "the Inline choice was not kept for the next visit");
    } finally { await context.close(); }
  });

  await check("oidc.provider-error", async () => {
    const { context, page } = await fresh();
    try {
      let callbackStatus;
      page.on("response", res => {
        const url = new URL(res.url());
        if (url.pathname === callbackPath && url.searchParams.get("error") === "access_denied") {
          callbackStatus = res.status();
        }
      });
      const text = await redirectSignIn(page, { deny: true });
      expect(idp.authorizations.length === 1 && !idp.tokenCalls.length, "denial restarted or redeemed sign-in");
      expect(callbackStatus < 500 && /declined|cancelled|failed|error|denied|try again|signing in/i.test(text),
        `provider denial: HTTP ${callbackStatus} ${text.slice(0, 150)}`);
    } finally { await context.close(); }
  });

  // oidc.authorize + oidc.sign-in + oidc.claims + oidc.sign-out share one sign-in.
  const sub = `sub-${randomUUID()}`;
  const email = `ada+${randomBytes(3).toString("hex")}@example.com`;
  function expectPrivate(output, address = email) {
    for (const value of [address, "Ada-PrivateTestName", "window.injected", "private-portrait.png"]) {
      expect(!output.includes(value), "personal detail exposed: " + value);
    }
  }
  const signed = await fresh();
  await signed.context.addCookies([{ url: appOrigin, name: "stray", value: "%" }]);
  const browserLogs = [];
  signed.page.on("console", message => browserLogs.push(message.text()));
  let beforeLogin;
  const beforeCallback = async () => {
    beforeLogin = (await signed.context.cookies(appOrigin)).find(c => c.name === example.session);
  };
  let signedText = "";
  let authorization;
  let tokenCall;
  await check("oidc.capacity", async () => {
    // Independent visitors, bounded concurrency, no redirects to the provider.
    const start = async () => {
      const res = await fetch(appOrigin + (example.login ?? "/login"), {
        redirect: "manual", headers: { "sec-fetch-site": "same-origin" },
      });
      await res.arrayBuffer();
      expect(res.status < 400, `login start: HTTP ${res.status}`);
    };
    for (let i = 0; i < 66; i++) await Promise.all(Array.from({ length: 16 }, start));
    signedText = await redirectSignIn(signed.page, { sub, email, mode: "ok", beforeCallback });
    authorization = idp.authorizations[0];
    tokenCall = idp.tokenCalls[0];
    expect(signedText.includes(sub), "new visitor could not sign in after cookie-less starts");
  });

  const userinfoCalls = idp.userinfoCalls;
  await check("oidc.authorize", async () => {
    expect(authorization, `clicking the button never reached the IdP's /authorize`);
    const a = authorization;
    expect(a.response_type === "code", `response_type=${a.response_type}`);
    expect(a.client_id === clientId, `client_id=${a.client_id}`);
    expect(a.redirect_uri === `${appOrigin}${callbackPath}`, `redirect_uri=${a.redirect_uri}, expected ${appOrigin}${callbackPath}`);
    expect((a.scope ?? "").split(" ").includes("openid"), `scope=${a.scope} has no openid`);
    if (identityOnly) expect(a.scope === "openid", "expected openid alone");
    expect(a.code_challenge_method === "S256", `code_challenge_method=${a.code_challenge_method}`);
    expect(/^[A-Za-z0-9_-]{43}$/u.test(a.code_challenge ?? ""), `code_challenge=${a.code_challenge}`);
    expect((a.state ?? "").length >= 16, `state=${a.state} (needs at least 16 characters of randomness)`);
    expect((a.nonce ?? "").length >= 16, `nonce=${a.nonce} (every example sends a fresh nonce of at least 16 characters)`);
  });

  await check("oidc.sign-in", async () => {
    expect(tokenCall, `the code was never exchanged at the token endpoint`);
    expect(identityOnly ? userinfoCalls === 0 : userinfoCalls > 0, "unexpected UserInfo call count: " + userinfoCalls);
    expect(!tokenCall.pkceFailed, `the token request's code_verifier does not match the challenge`);
    expect(signedText.includes(sub), `after the callback the page does not show the signed-in sub:\n${signedText.slice(0, 600)}`);
  });

  await check("oidc.claims", async () => {
    if (identityOnly) {
      expectPrivate(await signed.page.content());
      expect(signedText.includes(sub) && !signedText.includes(email), "expected only the subject");
      expect(signedText.includes("This site asks for no name, email or picture."), "missing privacy notice");
      expect(await signed.page.locator("pre").count() === 0, "displayed raw claims");
    } else expect(signedText.includes(email), `the page does not show the user's email (${email})`);
  });

  await check("oidc.escaped-claims", async () => {
    expect(signedText.includes(hostileName) === !identityOnly, "unexpected handling of hostile name");
    expect(await signed.page.locator('img[src="x"]').count() === 0, "claim created an image");
  });
  await check("oidc.private-logs", async () => {
    expectPrivate(browserLogs.join("\n"));
    expectPrivate(app.output);
  });
  await check("oidc.cookies", async () => {
    const cookies = await signed.context.cookies(appOrigin);
    for (const cookie of cookies.filter(c => c.name === example.session || c.name === "ultidem_returning")) {
      expect(cookie.httpOnly && cookie.sameSite === "Lax", "unsafe login cookie");
    }
    if (example.session) {
      const session = cookies.find(c => c.name === example.session);
      expect(session, "missing session cookie");
      if (beforeLogin) {
        expect(beforeLogin.httpOnly && beforeLogin.sameSite === "Lax", "unsafe pre-login cookie");
        expect(beforeLogin.value !== session.value, "session ID survived login");
      }
    }
    await signed.context.request.get(appOrigin + (example.logout ?? "/logout"), { maxRedirects: 0 });
    expect(await shows(signed.page, new URL(signed.page.url()).pathname, sub), "GET logged out");
  });

  await check("oidc.sign-out", async () => {
    const { page } = signed;
    expect(signedText.includes(sub), "not signed in to begin with");
    const control = page.getByRole("button", { name: /log ?out|sign ?out/iu })
      .or(page.getByRole("link", { name: /log ?out|sign ?out/iu })).first();
    // A server action or SPA fetch can still be in flight when click returns.
    const logoutPath = example.logoutAction ?? "/logout";
    const [response] = await Promise.all([
      page.waitForResponse(response => {
        const url = new URL(response.url());
        return response.request().method() === "POST" && url.origin === appOrigin && url.pathname === logoutPath;
      }, { timeout: 10_000 }).catch(error => {
        throw new Error(`No sign-out POST response for ${logoutPath}: ${error.message}`, { cause: error });
      }),
      control.click({ timeout: 10_000 }),
    ]);
    expect(response.status() < 400, `sign-out POST ${logoutPath}: HTTP ${response.status()}`);
    const error = await response.finished();
    expect(!error, `sign-out POST ${logoutPath} failed: ${error}`);
    for (const path of ["/", "/profile"]) {
      expect(!(await shows(page, path, sub)), `${path} still shows the sub after signing out`);
    }
  });
  await signed.context.close();

  const refused = (test, mode, extra = {}) => check(test, async () => {
    const { context, page } = await fresh();
    try {
      const badSub = `sub-${randomUUID()}`;
      const loginEmail = mode.endsWith("-userinfo") ? `refused+${randomUUID()}@example.com` : email;
      const text = await redirectSignIn(page, { sub: badSub, email: loginEmail, mode, ...extra });
      expect(idp.authorizations.length, "never reached /authorize");
      if (extra.tamperState) {
        expect(idp.tokenCalls.length === 0, "the code was redeemed although the state did not match");
      } else {
        expect(idp.tokenCalls.length > 0, "the code was never exchanged, so the ID token was never checked");
      }
      if (identityOnly && mode.endsWith("-userinfo")) {
        expect(idp.userinfoCalls === 0, "requested UserInfo");
        expect(text.includes(badSub) && await shows(page, "/profile", badSub), "verified subject lost");
        expectPrivate(await page.content(), loginEmail);
        expectPrivate(app.output, loginEmail);
        return;
      }
      if (mode.endsWith("-userinfo")) {
        expect(idp.userinfoCalls > 0, "never requested UserInfo");
        expect(!text.includes(loginEmail), "displayed profile despite invalid UserInfo");
        expect(!app.output.includes(loginEmail) && !app.output.includes(badSub), "logged claims despite invalid UserInfo");
      }
      expect(!text.includes(badSub), `signed in anyway (the page shows ${badSub})`);
      for (const path of ["/", "/profile"]) {
        expect(!(await shows(page, path, badSub)), `${path} shows ${badSub}: a session was made`);
      }
    } finally { await context.close(); }
  });
  await refused("oidc.refuse-state", "ok", { tamperState: true });
  await refused("oidc.refuse-signature", "bad-signature");
  await refused("oidc.refuse-unsigned", "unsigned");
  await refused("oidc.refuse-audience", "wrong-audience");
  await refused("oidc.refuse-issuer", "wrong-issuer");
  await refused("oidc.refuse-expired", "expired");
  await refused("oidc.userinfo-subject", "wrong-userinfo");
  await refused("oidc.userinfo-empty", "empty-userinfo");
  await refused("oidc.userinfo-status", "failed-userinfo");
  await refused("oidc.refuse-nonce", "wrong-nonce");

  await check("oidc.refuse-foreign-callback", async () => {
    const attacker = await fresh();
    const victim = await fresh();
    try {
      const attackerSub = `sub-${randomUUID()}`;
      idp.captured = null;
      await redirectSignIn(attacker.page, { sub: attackerSub, email, mode: "ok", capture: true });
      expect(idp.captured, "never reached /authorize");
      idp.next = { deny: true };
      const withoutState = new URL(idp.captured);
      withoutState.searchParams.delete("state");
      let relayed = false;
      victim.page.on("request", req => {
        if (req.method() === "POST" && req.url() === appOrigin + "/token") relayed = true;
      });
      await victim.page.goto(withoutState.href);
      if (spa) await waitForSpaCallback(victim.page);
      expect(!relayed && !idp.tokenCalls.length, "redeemed a callback without stored or returned state");
      await victim.page.goto(idp.captured);
      if (spa) await waitForSpaCallback(victim.page);
      expect(!(await bodyText(victim.page)).includes(attackerSub), "the victim's browser was signed in to the attacker's account");
      expect(idp.tokenCalls.length === 0, "the code was redeemed in a browser that never started the sign-in");
      for (const path of ["/", "/profile"]) {
        expect(!(await shows(victim.page, path, attackerSub)), `${path} shows the attacker's account in the victim's browser`);
      }
    } finally {
      await attacker.context.close();
      await victim.context.close();
    }
  });

  if (example.confirmation) {
    const success = "Confirmed. The same One ID just approved again.";
    const failure = "Confirmation failed. You are still signed in.";
    const sessionId = async context => (await context.cookies(appOrigin)).find(c => c.name === example.session)?.value;

    const profile = async page => {
      if (!identityOnly) return page.locator("pre").allTextContents();
      const html = await page.content();
      expectPrivate(html);
      expectPrivate(html, "changed@example.com");
      expectPrivate(app.output, "changed@example.com");
      expect(idp.userinfoCalls === 0, "unexpected UserInfo request");
      return page.locator("code").allTextContents();
    };
    const confirm = (test, plan, verify) => check(test, async () => {
      const { page, context } = await fresh();
      try {
        idp.next = { sub, email, mode: "ok" };
        await page.goto(appOrigin + "/login");
        const claims = await profile(page);
        if (identityOnly) deepStrictEqual(claims, ["sub", sub], "expected just the original subject");
        else expect(claims.length === 2 && claims.every(text => text.includes(sub)), "missing original claims");
        const login = idp.authorizations.at(-1);
        const before = await sessionId(context);
        idp.reset();
        idp.captured = null;
        idp.next = { sub, email: "changed@example.com", mode: "ok", ...plan };
        const link = page.getByRole("link", { name: "Confirm with One", exact: true });
        expect(await link.getAttribute("href") === "/confirm", "wrong confirmation link");
        await clickForAuthorization(page, link);
        const [a] = idp.authorizations;
        expect(idp.authorizations.length === 1 && a.scope === "openid" && a.prompt === "login", "expected fresh openid approval");
        expect(a.response_type === "code" && a.redirect_uri === appOrigin + callbackPath, "wrong confirmation flow");
        expect(a.code_challenge_method === "S256" && /^[A-Za-z0-9_-]{43}$/u.test(a.code_challenge), "missing S256 PKCE");
        for (const field of ["state", "nonce", "code_challenge"]) {
          expect(a[field]?.length >= 16 && a[field] !== login[field], "missing or reused " + field);
        }
        await verify(page, context, claims, before);
      } finally { await context.close(); }
    });

    const outcome = (message, exchanges) => async (page, context, claims, before) => {
      expect(idp.tokenCalls.length === exchanges, "unexpected number of code exchanges");
      expect(page.url() === appOrigin + "/profile", "did not return to profile");
      expect(await page.getByText(message, { exact: true }).isVisible(), "wrong confirmation result");
      deepStrictEqual(await profile(page), claims, "confirmation changed displayed claims");
      if (message === success) {
        const after = await sessionId(context);
        expect(before && after && before !== after, "session ID survived confirmation");
        await page.getByText("This check needs the One browser extension, and it did not answer in this browser. Your sign-in is not affected. On localhost, first turn on Settings, Advanced, Allow localhost pages in the extension, then reload this page.", { exact: true }).waitFor();
      } else {
        expect(!(await bodyText(page)).includes(success), "confirmed a refused request");
      }
      await page.reload();
      deepStrictEqual(await profile(page), claims, "confirmation changed stored claims");
      expect(!(await bodyText(page)).includes(message), "confirmation message repeated");
    };

    await confirm("confirm.same", {}, outcome(success, 1));
    await confirm("confirm.different", { sub: randomUUID() },
      outcome("That was a different One ID. You are still signed in as before.", 1));
    await confirm("confirm.refuse-state", { tamperState: true }, outcome(failure, 0));
    await confirm("confirm.refuse-nonce", { mode: "wrong-nonce" }, outcome(failure, 1));
    await confirm("confirm.provider-error", { deny: true }, outcome("Confirmation cancelled. You are still signed in.", 0));

    await confirm("confirm.signed-out", { capture: true }, async (page, context) => {
      expect(idp.captured, "missing confirmation callback");
      await context.clearCookies();
      await page.goto(idp.captured);
      expect(!idp.tokenCalls.length, "redeemed a signed-out callback");
      for (const path of ["/profile", "/confirm"]) {
        await page.goto(appOrigin + path);
        expect(page.url() === appOrigin + "/", "signed-out browser reached " + path);
      }
      expect(idp.authorizations.length === 1, "started confirmation while signed out");
    });

    await confirm("confirm.abandoned", { capture: true }, async page => {
      const abandoned = idp.captured;
      const nextSub = randomUUID();
      idp.next = { sub: nextSub, email, mode: "ok", capture: true };
      await page.goto(appOrigin + "/login");
      const login = idp.captured;
      expect(abandoned && login && abandoned !== login, "missing callbacks");
      await page.goto(abandoned);
      expect(!idp.tokenCalls.length, "redeemed an abandoned confirmation");
      await page.goto(login);
      expect((await bodyText(page)).includes(nextSub), "abandoned confirmation disrupted sign-in");
    });
  }

  // --- the extension path, as the extension drives it --------------------------------
  const installExtension = context => context.addInitScript(origin => {
    if (window !== window.top || location.origin !== origin) return;
    window.addEventListener("message", async ({ source, origin: sender, data }) => {
      if (source !== window || sender !== origin || !data?.requestId) return;
      const { type, requestId, payload } = data;
      if (type === "ULTIDEM_EXTENSION_GET_INFO") {
        window.postMessage({ type: "ULTIDEM_EXTENSION_INFO", requestId, payload: { name: "One" } }, origin);
        window.extensionProbed = true;
      } else if (type === "ULTIDEM_CREDENTIAL_PRESENT") {
        const presentation = await window.presentCredentials(payload.request);
        window.postMessage({ type: "ULTIDEM_CREDENTIAL_PRESENTED", requestId, payload: { presentation } }, origin);
      }
    });
  }, appOrigin);

  async function checkExtensionButton(withExtension) {
    const { context, page } = await fresh();
    const errors = [];
    const logs = [];
    page.on("console", message => logs.push(message.text()));
    const mints = [];
    page.on("pageerror", error => errors.push(error.message));
    page.on("request", req => {
      if (req.method() === "POST" && req.url() === appOrigin + "/signin/request") mints.push(req);
    });
    const button = page.getByRole("button", { name: "Sign in with the One extension", exact: true });
    const help = page.getByText(
      "This button needs the One browser extension, and it did not answer in this browser. Install or unlock it and try again, or use the main Sign in with One button, which also works with the One app on your phone. On localhost, first turn on Settings, Advanced, Allow localhost pages in the extension, then reload this page.",
      { exact: true },
    );
    let holderSub;
    try {
      if (withExtension) {
        await context.exposeFunction("presentCredentials", async request => {
          expect(mints.length === 1, "expected one presentation request from the click");
          const response = await mints[0].response();
          expect(response?.ok(), "presentation request failed");
          deepStrictEqual(request, (await response.json()).request, "bridge request differs from the minted request");
          if (identityOnly) deepStrictEqual(request.credentials, []);
          const answer = await buildPresentation({
            origin: appOrigin, clientBindingVerified: true, request, credentials: held, s: nymSecret, now: now(), resolver,
          });
          expect(answer.ok, `the holder refused the request: ${answer.reason}`);
          holderSub = answer.presentation.sub;
          return answer.presentation;
        });
        await installExtension(context);
      }

      await page.goto(appOrigin + "/");
      // The button can be server-rendered before the page attaches its handler.
      if (withExtension) await page.waitForFunction(() => window.extensionProbed);
      else await help.waitFor();
      expect(mints.length === 0, "minted a request before the click");

      if (withExtension) {
        const [verified] = await Promise.all([
          waitForPost(page, "/signin/verify"),
          button.click(),
        ]);
        expect(verified.ok() && holderSub, "the page did not verify the holder's presentation");
        // The app can show the result inline or navigate to the signed-in profile.
        await page.waitForFunction(({ sub, identityOnly }) => {
          const text = document.body?.innerText;
          return text?.includes(sub) && (identityOnly || text.includes("ada@example.com"));
        }, { sub: holderSub, identityOnly });
        if (identityOnly) {
          expect((await bodyText(page)).includes("This site asks for no name, email or picture."), "missing privacy notice");
          deepStrictEqual(await verified.json(), { verified: true, sub: holderSub });
          expect(!(await bodyText(page)).includes("Email not shared"), "reported a declined email");
          expectPrivate(await page.content(), "ada@example.com");
          await page.goto(appOrigin + "/profile");
          expect((await bodyText(page)).includes(holderSub), "direct session lost");
          expectPrivate(await page.content(), "ada@example.com");
          expectPrivate(logs.join("\n"), "ada@example.com");
        }
        expect(mints.length === 1, "expected exactly one request from the click");
      } else {
        // The initial probe also shows help. Require the click to clear and restore it.
        await button.click();
        await help.waitFor({ state: "hidden" });
        await help.waitFor();
        expect(mints.length === 0, "minted a request without an extension");
      }
    } finally {
      await context.close();
      expect(!errors.length, `page errors: ${errors.join(", ")}`);
    }
  }

  await check("presentation.button", () => checkExtensionButton(true));
  await check("presentation.no-extension", () => checkExtensionButton(false));

  const jar = new Map();
  const issued = [];
  async function post(path, body) {
    const response = await fetch(`${appOrigin}${path}`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        origin: appOrigin,
        referer: `${appOrigin}/`,
        ...(jar.size ? { cookie: [...jar].map(([k, v]) => `${k}=${v}`).join("; ") } : {}),
      },
      body: JSON.stringify(body),
    });
    for (const line of response.headers.getSetCookie()) {
      issued.push(line);
      const [pair] = line.split(";");
      const at = pair.indexOf("=");
      jar.set(pair.slice(0, at).trim(), pair.slice(at + 1).trim());
    }
    const text = await response.text();
    try {
      return { status: response.status, json: JSON.parse(text) };
    } catch {
      throw new Error(`${path}: HTTP ${response.status}, not JSON: ${text.slice(0, 300)}`);
    }
  }

  let request;
  let built;
  jar.set("stray", "%");
  await check("presentation.request", async () => {
    const minted = await post("/signin/request", {});
    request = minted.json?.request;
    expect(minted.status === 200 && request, `HTTP ${minted.status} ${JSON.stringify(minted.json).slice(0, 300)}`);
    expect(request.v === PRESENTATION_VERSION, `request is v${request.v}, the verifier speaks v${PRESENTATION_VERSION}`);
    const valid = validatePresentationRequest(request, resolver);
    expect(valid.ok, `request does not validate: ${valid.reason}${valid.detail ? ` (${valid.detail})` : ""}`);
    expect(request.origin === appOrigin, `request origin ${request.origin}`);
    expect(request.client?.id === clientId && request.client?.issuer === issuerUri, `request client ${JSON.stringify(request.client)}`);
    expect(request.credentials.every(c => c.facts.every(id => id === factIds.email)), "sign-in requested additional facts");
    if (identityOnly) deepStrictEqual(request.credentials, []);
    else expect(request.credentials.some((entry) => entry.facts.includes(factIds.email)), "the request does not ask for the email fact");
    expect(idp.bindingFetches > 0, "the app never fetched its client binding");
  });

  const pendingCookie = jar.get(example.session);
  await check("presentation.browser", async () => {
    expect(request, "no request to answer");
    built = await buildPresentation({ origin: appOrigin, clientBindingVerified: true, request, credentials: held, s: nymSecret, now: now(), resolver });
    expect(built.ok, `the holder refused the request: ${built.reason}`);
    const other = await fetch(appOrigin + "/signin/request", {
      method: "POST", headers: { "content-type": "application/json" }, body: "{}",
    });
    expect(other.ok, "could not mint in another browser");
    const cookie = other.headers.getSetCookie().map(line => line.split(";")[0]).join("; ");
    const foreign = await fetch(appOrigin + "/signin/verify", {
      method: "POST", headers: { "content-type": "application/json", origin: appOrigin, cookie },
      body: JSON.stringify({ nonce: request.nonce, presentation: built.presentation }),
    });
    expect(foreign.status === 403 || (await foreign.json()).verified === false, "accepted another browser's proof");
  });

  await check("presentation.json", async () => {
    for (const path of ["/signin/request", "/signin/verify"]) {
      const res = await fetch(appOrigin + path, {
        method: "POST", headers: { "content-type": "text/plain", cookie: [...jar].map(p => p.join("=")).join("; ") },
        body: JSON.stringify({ nonce: request.nonce, presentation: built.presentation }),
      });
      expect(res.status >= 400 && res.status < 500, `${path} accepted text/plain`);
    }
  });
  await check("presentation.verify", async () => {
    const verdict = await post("/signin/verify", {
      nonce: request.nonce, presentation: built.presentation,
      ...(identityOnly && { email: "ada@example.com", name: hostileName, picture }),
    });
    expect(verdict.json?.verified === true, `HTTP ${verdict.status} ${JSON.stringify(verdict.json).slice(0, 300)}`);
    expect(verdict.json.sub === built.presentation.sub, `sub ${verdict.json.sub} != the holder's ${built.presentation.sub}`);
    if (identityOnly) deepStrictEqual(verdict.json, { verified: true, sub: built.presentation.sub });
    else expect(verdict.json.email === "ada@example.com", `email ${JSON.stringify(verdict.json.email)}`);
  });

  await check("presentation.cookies", async () => {
    expect(issued.length, "no browser cookie");
    for (const line of issued) {
      if (/; *Max-Age=0\b/i.test(line)) continue; // deletion, not a live credential
      expect(/; *HttpOnly/i.test(line) && /; *SameSite=Lax/i.test(line), "unsafe browser cookie");
    }
    expect(!pendingCookie || pendingCookie !== jar.get(example.session), "session ID survived verification");
    expectPrivate(app.output, "ada@example.com");
  });

  await check("presentation.replay", async () => {
    expect(built?.ok, "no presentation to replay");
    const replay = await post("/signin/verify", { nonce: request.nonce, presentation: built.presentation });
    expect(replay.json?.verified === false, `replay accepted: HTTP ${replay.status} ${JSON.stringify(replay.json).slice(0, 300)}`);
  });

  await check("presentation.assurance", async () => {
    // Every app must decline an unsolicited approval, even with a real login cookie.
    const forged = await post("/signin/verify", { nonce: "unsolicited", presentation: built.presentation, assurance: "high" });
    expect(forged.json.verified === false, "trusted a browser-supplied assertion");
    if (identityOnly) {
      // Even with no optional facts, the identity proof needs assurance and expiry.
      for (const [field, reason] of [
        ["assurance", "ASSURANCE_MISSING"],
        ["exp", "EXP_MISSING"],
        ["exp", "CREDENTIAL_EXPIRED"],
      ]) {
        const request = (await post("/signin/request", {})).json.request;
        deepStrictEqual(request.credentials, []);
        const answer = await buildPresentation({ origin: appOrigin, clientBindingVerified: true,
          request, credentials: held, s: nymSecret, now: now(), resolver });
        expect(answer.ok, "identity proof failed");
        const { disclosed } = answer.presentation.proofs[0];
        // Move back whole weeks to keep the identity expiry on its Sunday grid.
        if (reason === "CREDENTIAL_EXPIRED") disclosed.exp -= 4 * 7 * 86400;
        else delete disclosed[field];
        const verdict = await post("/signin/verify", { nonce: request.nonce, presentation: answer.presentation });
        deepStrictEqual(verdict.json, { verified: false, reason });
      }
    }
    if (!example.ageGate) return;
    const cookie = [...jar].map(pair => pair.join("=")).join("; ");
    for (const id of ["name", "name_dob"]) {
      const slots = id === "name" ? ["v1", "v2"] : ["v1", "v2", "v3"];
      for (const [allowLowAge, passport, keptStronger] of [
        [false, false, false], [true, false, false], [false, true, false], [true, false, true],
      ]) {
        const checks = [id, "citizen_us"];
        const { request } = (await post("/verify/request", { checks, allowLowAge })).json;
        deepStrictEqual(request.credentials, [
          { facts: allowLowAge ? [factIds.document_identity, factIds.document_identity_low] : [factIds.document_identity], disclose: slots },
          { facts: [factIds.citizen_us], disclose: ["v1"] },
        ]);
        const proofs = passport ? [factIds.document_identity, factIds.citizen_us] : [factIds.document_identity_low];
        const answer = await buildPresentation({ origin: appOrigin, clientBindingVerified: true,
          request, credentials: [...held, ...proofs.map(fact => documents.get(fact))], s: nymSecret, now: now(), resolver });
        expect(answer.ok, "document presentation failed");
        const body = { nonce: request.nonce, presentation: answer.presentation, allowLowAge: !allowLowAge };
        const verdict = (await post("/verify/submit", body)).json;
        const doc = verdict.checks.find(c => c.id === id);
        const citizen = verdict.checks.find(c => c.id === "citizen_us");
        deepStrictEqual(citizen.status, passport ? "verified" : "not_proven");
        deepStrictEqual(citizen.hint, passport ? "" : citizenshipHint);
        deepStrictEqual(doc.status, passport || allowLowAge ? "verified" : "not_proven");
        deepStrictEqual(Boolean(doc.keptStronger), keptStronger);
        deepStrictEqual(doc.hint, passport || allowLowAge ? "" : retryHint);
        if (passport || allowLowAge) {
          deepStrictEqual(doc.level, passport ? "substantial" : "low");
          deepStrictEqual(doc.evidence, passport ? ", from a passport or wallet licence" : ", from a physical licence");
          deepStrictEqual(doc.disclosed.birthdate, id === "name" ? undefined : identityFields.v3);
        }
        deepStrictEqual((await post("/verify/submit", body)).json.reason, "NONCE_UNKNOWN_OR_REPLAYED");
      }
    }
    const [weak, strong, estimate] = ages;
    for (const [credentials, allowLowAge, expectedLevel, hasAccess] of [
      [[estimate], false, null, false],
      [[weak], false, null, false],
      [[estimate], true, "low", false],
      [[strong], false, "substantial", true],
      [[estimate, strong], true, "substantial", true],
      [[estimate], true, "low", true],
      [[weak], false, null, true],
    ]) {
      const age = (await post("/verify/request", { checks: ["age18"], allowLowAge })).json.request;
      deepStrictEqual(age.credentials.map(c => c.facts), [allowLowAge
        ? [factIds.age, factIds.age_low, factIds.age_estimate] : [factIds.age]]);
      const answer = await buildPresentation({ origin: appOrigin, clientBindingVerified: true,
        request: age, credentials: [...held, ...credentials], s: nymSecret, now: now(), resolver });
      expect(answer.ok, "age presentation failed");
      // Lie in both directions at submit. Only the minted request counts.
      const verdict = await post("/verify/submit", {
        nonce: age.nonce, presentation: answer.presentation, allowLowAge: !allowLowAge,
      });
      expect(verdict.json.verified, "invalid presentation");
      const [check] = verdict.json.checks;
      deepStrictEqual(check.status, expectedLevel ? "verified" : "not_proven");
      if (!expectedLevel) deepStrictEqual(check.hint, retryHint);
      if (credentials.includes(weak)) deepStrictEqual(check.disclosed.over_18, 1);
      if (expectedLevel) {
        deepStrictEqual(check.level, expectedLevel);
        deepStrictEqual(check.disclosed.over_18, 1);
        if (expectedLevel === "low") expect(check.evidence.includes("estimate"), "missing estimate label");
      }
      const area = await fetch(appOrigin + "/restricted/18", { headers: { cookie } });
      expect(area.status === (hasAccess ? 200 : 403), "wrong direct age gate decision");
      if (!hasAccess && expectedLevel) expect((await area.text()).includes("stronger proof"), "missing gate guidance");
    }

    const { context, page } = await fresh();
    try {
      await redirectSignIn(page, { sub, email, mode: "ok" });
      const verifyOidc = async (level, expectedNotice, expectedStatus, extra = "") => {
        const low = extra.includes("allowLowAge=1");
        idp.next = { sub, email, mode: "ok", level,
          extraClaims: { given_name: "Ada", family_name: "Lovelace", birthdate: "1815-12-10", nationalities: ["USA"] },
          lifetime: level === "substantial" ? 6 : 600 };
        if (extra.includes("check=name")) {
          // The callback cannot change the minimum in either direction.
          idp.next.callbackLowAge = low ? "0" : "1";
          await page.goto(appOrigin + "/verify?check=age18" + extra);
          const option = page.getByLabel("Also accept weaker checks: an age estimate or a physical driving licence");
          deepStrictEqual(await option.isChecked(), false);
          deepStrictEqual(await page.locator("#age-requirement").innerText(), "A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off.");
          await option.setChecked(low);
          await page.locator("#verify-oidc").click();
          await page.getByText("OpenID Connect results", { exact: true }).waitFor();
        } else {
          await page.goto(appOrigin + "/verify/oidc?check=age18" + extra);
        }
        deepStrictEqual(await page.getByText(retryHint, { exact: true }).count(), level === "low" && !low ? 1 : 0);
        const requested = JSON.parse(idp.authorizations.at(-1).claims).id_token.verified_claims;
        deepStrictEqual(requested.verification.assurance_level?.values, low ? ["low", "substantial", "high"] : undefined);
        const results = page.locator("section.card").filter({ has: page.locator(".check-list") });
        deepStrictEqual(await results.locator(".notice").allTextContents(), expectedNotice);
        const text = await results.locator(".check-list").innerText();
        if (low) expect(text.includes("from an estimate"), "missing low label");
        if (extra.includes("check=name")) {
          deepStrictEqual(await results.locator(".check-list .badge").allTextContents(),
            level !== "low" ? ["Verified", "Verified", "Verified"] :
              low ? ["Verified", "Verified", "not proven"] : ["not proven", "not proven", "not proven"]);
          deepStrictEqual(await results.getByText(citizenshipHint, { exact: true }).count(), level === "low" ? 1 : 0);
          const name = extra.includes("name_dob") ? "Legal name and date of birth" : "Legal name";
          if (low || level !== "low") {
            expect(text.includes(name + (low ? ", from a physical licence" : ", from a passport or wallet licence")), "document evidence");
            deepStrictEqual(text.includes("1815-12-10"), extra.includes("name_dob"));
          }
        }
        const res = await context.request.get(appOrigin + "/restricted/18");
        expect(res.status() === expectedStatus, `wrong gate decision for ${level}`);
      };
      await verifyOidc("low", [], 403);
      await verifyOidc("low", [], 403, "&check=name_dob&check=citizen_us");
      await verifyOidc("low", ["Proven checks were saved to your account."], 403, "&check=email");
      await verifyOidc("low", ["Proven checks were saved to your account."], 403, "&allowLowAge=1&check=name&check=citizen_us");
      await verifyOidc("low", ["Proven checks were saved to your account."], 403, "&allowLowAge=1&check=name_dob&check=citizen_us");
      await verifyOidc("substantial", ["Saved to your account."], 200, "&check=name_dob&check=citizen_us");
      const originalExpiry = idp.next.expiresAt;
      // Neither accepted nor rejected low evidence may revoke or renew strong access.
      await verifyOidc("low", ["Your account kept the stronger proof already on file."], 200, "&allowLowAge=1&check=name_dob&check=citizen_us");
      await verifyOidc("low", [], 200);
      await until(() => now() >= originalExpiry, 7000);
      expect((await context.request.get(appOrigin + "/restricted/18")).status() === 403, "expired approval still works");
    } finally { await context.close(); }
  });

  await check("presentation.declined", async () => {
    jar.clear();
    const second = (await post("/signin/request", {})).json?.request;
    expect(second?.v === PRESENTATION_VERSION, `second request: ${JSON.stringify(second).slice(0, 300)}`);
    if (identityOnly) deepStrictEqual(second.credentials, []);
    const answer = await buildPresentation({ origin: appOrigin, clientBindingVerified: true, request: second,
      credentials: identityOnly ? [held[0]] : held, s: nymSecret, now: now(),
      declined: identityOnly ? [] : [factIds.email], resolver });
    expect(answer.ok, `the holder refused: ${answer.reason}`);
    const verdict = await post("/signin/verify", { nonce: second.nonce, presentation: answer.presentation });
    expect(verdict.json?.verified === true, `HTTP ${verdict.status} ${JSON.stringify(verdict.json).slice(0, 300)}`);
    expect(verdict.json.sub === answer.presentation.sub, `sub ${verdict.json.sub}`);
    if (identityOnly) {
      deepStrictEqual(answer.presentation.proofs.map(proof => proof.fact), ["identity:core"]);
      deepStrictEqual(verdict.json, { verified: true, sub: answer.presentation.sub });
      expect(idp.catalogueFetches === initialFetches, "fetched unused fact definitions");
    }
    expect(!verdict.json.email, `an email came through although the user declined it: ${verdict.json.email}`);
  });

  await check("presentation.refuse-tampered", async () => {
    jar.clear();
    const third = (await post("/signin/request", {})).json?.request;
    expect(third, "no request");
    const answer = await buildPresentation({ origin: appOrigin, clientBindingVerified: true, request: third, credentials: held, s: nymSecret, now: now(), resolver });
    expect(answer.ok, `the holder refused: ${answer.reason}`);
    // Claim another subject: the proofs were made for the holder's own.
    const forged = { ...answer.presentation, sub: `${answer.presentation.sub.slice(0, -4)}AAAA` };
    const verdict = await post("/signin/verify", { nonce: third.nonce, presentation: forged });
    expect(verdict.json?.verified !== true, `a presentation with a changed sub was accepted: ${JSON.stringify(verdict.json).slice(0, 300)}`);
  });

  // Exercise both paths on a real profile. The provider signs the test
  // holder's client-specific subject so the very same user can do either.
  const mismatch = "That approval came from a different One ID than the one you signed in with. Switch back to that One ID, or sign out and sign in with this one.";
  const neutral = "not proven. Not proven means the proof was too weak or missing. If it was missing, this site cannot tell why.";
  const strictFailure = neutral + " " + retryHint;
  const strongLabel = "Over 18, from a passport or wallet licence";
  const privateValue = "private-age-only@example.com";
  // An expiry refresh from the previous page can finish after navigation.
  // Keep only requests started since the last main-frame commit.
  async function withAgeResult(page, navigate) {
    let onApp = false;
    let request;
    const committed = frame => {
      if (frame !== page.mainFrame()) return;
      onApp = new URL(frame.url()).origin === appOrigin;
      request = undefined;
    };
    const isResult = req => onApp && req.url() === appOrigin + "/age/result" &&
      req.method() === "GET" && req.frame() === page.mainFrame();
    const remember = req => {
      if (isResult(req)) request ??= req;
    };
    page.on("framenavigated", committed);
    page.on("request", remember);
    try {
      await navigate();
      // The widget may already have fetched the result before the load event.
      const result = request ?? await page.waitForRequest(isResult);
      const response = await result.response();
      expect(response, "GET /age/result failed: " + result.failure()?.errorText);
      expect(response.ok(), `GET /age/result: HTTP ${response.status()}`);
      await response.json();
    } finally {
      page.off("request", remember);
      page.off("framenavigated", committed);
    }
  }

  const ageTest = (name, run) => check(name, async () => {
    const { context, page } = await fresh();
    page.setDefaultTimeout(6000);
    const logs = [];
    page.on("console", msg => logs.push(msg.text()));
    try {
      const subject = name === "age.wrong-sub" ? randomUUID() : built.presentation.sub;
      await withAgeResult(page, () => redirectSignIn(page, { sub: subject, email, mode: "ok" }));
      const section = page.getByRole("region", { name: "Age check" });
      const option = section.getByLabel("Also accept weaker checks: an age estimate or a physical driving licence");
      const direct = section.getByRole("button", { name: "Check with the One extension", exact: true });
      const result = async () => (await context.request.get(appOrigin + "/age/result")).json();
      const show = async text => {
        await section.getByText(text, { exact: true }).waitFor();
        expect((await bodyText(page)).includes(subject), "changed the signed-in subject");
      };
      await section.waitFor();
      const login = idp.authorizations.at(-1);
      expect(!login.claims, "sign-in requested extra claims");
      deepStrictEqual(login.scope.split(" ").sort(), identityOnly ? ["openid"] : ["email", "openid", "profile"]);
      const profile = await page.locator("pre").allTextContents();
      expect(!(await option.isChecked()), "low assurance on by default");
      expect((await result()).proof === null, "new session inherited an approval");
      const oidc = async (level, allow, extra = {}) => {
        await option.setChecked(allow);
        idp.next = { sub: subject, email: privateValue, level, mode: "ok", extraClaims: { birthdate: "1911-01-07" }, ...extra };
        const before = idp.userinfoCalls;
        const start = () => clickForAuthorization(page, section.getByRole("button", { name: "Check with One", exact: true }));
        if (extra.capture) await start();
        else await withAgeResult(page, start);
        const a = idp.authorizations.at(-1);
        deepStrictEqual([a.scope, a.prompt, a.code_challenge_method], ["openid", "consent", "S256"]);
        expect(a.nonce?.length >= 16 && a.state?.length >= 16, "missing nonce or state");
        const verification = { trust_framework: null };
        if (allow) verification.assurance_level = { values: ["low", "substantial", "high"] };
        deepStrictEqual(JSON.parse(a.claims), { id_token: { verified_claims: { verification, claims: { age_over_18: null } } } });
        deepStrictEqual(idp.userinfoCalls, before, "age check fetched profile data");
        return idp.next;
      };
      await run({ page, context, section, option, direct, result, show, oidc });
      deepStrictEqual(await page.locator("pre").allTextContents(), profile, "age approval altered the profile");
      const output = [await page.content(), ...logs, app.output, JSON.stringify(await result())].join("\n");
      for (const secret of [privateValue, "1911-01-07", "test@1"]) expect(!output.includes(secret), "extra disclosure: " + secret);
    } finally { await context.close(); }
  });

  await check("age.signed-out", async () => {
    const { context } = await fresh();
    try {
      for (const path of ["/age", "/age/result", "/age/request", "/age/verify"]) {
        const post = path === "/age/request" || path === "/age/verify";
        const response = await context.request.fetch(appOrigin + path, {
          method: post ? "POST" : "GET", maxRedirects: 0, ...(post && { data: {} }),
        });
        expect([401, 403].includes(response.status()), path + " available before sign-in");
      }
    } finally { await context.close(); }
  });

  await ageTest("age.profile", async ({ section, direct, show }) => {
    const text = await section.innerText();
    expect(text.includes("Check that you are over 18") && text.includes("A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off."), "missing age explanation");
    await direct.click();
    await show("The One extension did not answer. Check that it is installed and unlocked. In the extension, turn on Settings → Advanced → Allow localhost pages, then reload this page.");
  });

  await ageTest("age.oidc", async ({ page, oidc, show, result }) => {
    await oidc("low", false);
    await show(strictFailure);
    deepStrictEqual((await result()).proof, null);
    await oidc("low", true, { extraClaims: { age_over_18: false } });
    await show(neutral);
    await oidc("low", true);
    await show("Over 18, from an estimate or a less certain document check (such as a physical licence)");
    deepStrictEqual((await result()).proof.level, "low");
    await oidc("high", false, { lifetime: 3600 });
    await show(strongLabel);
    const proof = (await result()).proof;
    expect(proof.level === "high" && proof.exp <= now() + 600 && proof.exp > now(), "wrong level or lifetime");
    await oidc("low", true);
    await withAgeResult(page, () => page.reload());
    await show(strongLabel);
    deepStrictEqual((await result()).proof, proof);
  });

  await ageTest("age.expiry", async ({ page, section, oidc, result, show }) => {
    const plan = await oidc("substantial", false, { lifetime: 4 });
    await show(strongLabel);
    deepStrictEqual((await result()).proof.exp, plan.expiresAt);
    await section.getByText(strongLabel, { exact: true }).waitFor({ state: "hidden", timeout: 8000 });
    expect(now() >= plan.expiresAt, "age proof disappeared before expiry");
    await withAgeResult(page, () => page.reload());
    deepStrictEqual((await result()).proof, null);
    expect(!(await section.innerText()).includes(strongLabel), "expired proof shown");
  });

  await ageTest("age.callback", async ({ page, oidc, result, show }) => {
    await oidc("low", false, { capture: true });
    const callback = new URL(idp.captured);
    callback.searchParams.set("allowLowAge", "1");
    const other = await fresh();
    try {
      const calls = idp.tokenCalls.length;
      await other.page.goto(callback.href);
      deepStrictEqual(idp.tokenCalls.length, calls, "exchanged another browser’s age code");
      expect(!(await shows(other.page, "/", built.presentation.sub)), "an age callback signed in another browser");
    } finally { await other.context.close(); }
    await page.goto(callback.href);
    await show(strictFailure);
    deepStrictEqual((await result()).proof, null);
    const calls = idp.tokenCalls.length;
    await page.goto(callback.href);
    await show("This verification request expired or was already used. Please try again.");
    deepStrictEqual(idp.tokenCalls.length, calls);
    await oidc("high", false, { tamperState: true });
    deepStrictEqual(idp.tokenCalls.length, calls, "exchanged a code with the wrong state");
    for (const mode of ["wrong-nonce", "expired", "wrong-audience", "bad-signature"]) {
      await oidc("high", false, { mode });
      deepStrictEqual((await result()).proof, null);
    }
  });

  const answerAge = async (request, credential) => {
    const answer = await buildPresentation({ origin: appOrigin, clientBindingVerified: true,
      request, credentials: credential ? [...held, credential] : held, s: nymSecret, now: now(), resolver });
    expect(answer.ok, "could not build age proof");
    return answer.presentation;
  };
  await ageTest("age.wrong-sub", async ({ page, context, result, oidc, show }) => {
    await oidc("high", false, { sub: randomUUID() });
    await show(mismatch);
    deepStrictEqual((await result()).proof, null);
    const { request } = await (await context.request.post(appOrigin + "/age/request", { data: {} })).json();
    const data = { nonce: request.nonce, presentation: await answerAge(request, ages[1]) };
    const verdict = await (await context.request.post(appOrigin + "/age/verify", { data })).json();
    deepStrictEqual(verdict.reason, "SUBJECT_NOT_SIGNED_IN_USER");
    await withAgeResult(page, () => page.reload());
    await show(mismatch);
    deepStrictEqual((await result()).proof, null);
  });

  await ageTest("age.direct", async ({ page, context, result, option, direct, show }) => {
    const [weak, strong, estimate] = ages;
    let credential;
    await context.exposeFunction("presentCredentials", request => answerAge(request, credential));
    await installExtension(context);
    await withAgeResult(page, () => page.reload());
    let prior;
    for (const [proof, allow, label, level] of [
      [estimate, false, strictFailure, null],
      [weak, false, strictFailure, null],
      [null, true, neutral, null],
      [estimate, true, "Over 18, from an age estimate", "low"],
      [weak, true, "Over 18, from a less certain document check", "low"],
      [strong, false, strongLabel, "substantial"],
      [estimate, true, strongLabel, "substantial"],
    ]) {
      credential = proof;
      await option.setChecked(allow);
      await page.route("**/age/verify", route => {
        const data = { ...route.request().postDataJSON(), allowLowAge: !allow };
        return route.continue({ postData: JSON.stringify(data) });
      }, { times: 1 });
      const [mint, submit] = await Promise.all([
        waitForPost(page, "/age/request"),
        waitForPost(page, "/age/verify"),
        direct.click(),
      ]);
      const { request } = await mint.json();
      const verdict = await submit.json();
      deepStrictEqual(Object.keys(verdict).sort(), level ? ["proof"] : ["proof", "reason"]);
      if (level) deepStrictEqual(Object.keys(verdict.proof).sort(), ["evidence", "exp", "level"]);
      deepStrictEqual(verdict, await result(), "only the saved proof and outcome should be returned");
      deepStrictEqual(request.credentials, [{ disclose: ["v3"], facts: allow
        ? [factIds.age, factIds.age_low, factIds.age_estimate] : [factIds.age] }]);
      await show(label);
      const saved = (await result()).proof;
      deepStrictEqual(saved?.level ?? null, level);
      if (saved) expect(saved.exp > now() && saved.exp <= now() + 600, "invalid direct expiry");
      if (prior?.level === "substantial") deepStrictEqual(saved, prior);
      prior = saved;
      const data = submit.request().postDataJSON();
      const replay = await context.request.post(appOrigin + "/age/verify", { data });
      deepStrictEqual((await replay.json()).reason, "NONCE_UNKNOWN_OR_REPLAYED");
      deepStrictEqual((await result()).proof, saved);
    }
    await withAgeResult(page, () => page.reload());
    await show(strongLabel);
  });

  await check("presentation.capacity", async () => {
    jar.clear();
    const first = (await post("/signin/request", {})).json.request;
    expect(first, "no initial request");
    const original = new Map(jar);
    // Keep the initial browser's cookie so a changed nonce cookie alone
    // cannot make an unbounded server-side store appear to pass.
    for (let i = 0; i < 128; i++) {
      jar.clear();
      const next = await post("/signin/request", {});
      expect(next.status === 200 && next.json.request, `mint ${i + 1}: HTTP ${next.status}`);
    }
    jar.clear();
    for (const [key, value] of original) jar.set(key, value);
    const reply = await post("/signin/verify", { nonce: first.nonce });
    expect(reply.json.reason === "NONCE_UNKNOWN_OR_REPLAYED", "old request still retained");
  });

  await stopApp(app);
}

const report = {};
let failed = 0;
for (const name of selected) {
  const results = [];
  report[name] = results;
  try {
    await suiteFor(name, results);
  } catch (error) {
    results.push({ test: "suite", ok: false, detail: error.stack });
    console.log(`  FAIL suite: ${error.stack}`);
  }
  const required = EXAMPLES[name].confirmation ? [...TESTS, ...CONFIRMATION_TESTS] : TESTS;
  const errors = completenessErrors(required, results);
  if (errors.length) {
    const detail = errors.join(", ");
    console.log(`  FAIL completeness: ${detail}`);
    results.push({ test: "completeness", ok: false, detail });
  }
  failed += results.filter((r) => !r.ok).length;
}
await browser.close();
await stopApp(sidecar);
idpServer.close();

if (selected.length > 1) {
  const tests = [...new Set([...TESTS, ...Object.values(report).flat().map((r) => r.test)])];
  console.log(`\n${"".padEnd(30)} ${selected.map((n) => n.slice(0, 7).padEnd(8)).join("")}`);
  for (const test of tests) {
    const row = selected.map((n) => {
      const r = report[n].find((x) => x.test === test);
      return (r ? (r.ok ? "ok" : "FAIL") : "-").padEnd(8);
    });
    console.log(`${test.padEnd(30)} ${row.join("")}`);
  }
}
console.log(failed ? `\nconformance: ${failed} failure(s)` : "\nconformance: all passed");
process.exit(failed ? 1 : 0);
