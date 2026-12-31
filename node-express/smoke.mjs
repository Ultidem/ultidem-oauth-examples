/**
 * Offline smoke test for the direct sign-in verifier: stands up test-only
 * issuers, issues an identity credential and fact credentials (email, age,
 * a document name) to a fake holder, builds presentations for requests this
 * server would mint, and checks that verification accepts them — and rejects
 * a replay, a wrong origin and another request, reports unproven facts in
 * `omitted`, and drops a fact definition that does not hash to its ID. No
 * network, no extension. Run: `npm run smoke`.
 */
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import {
  beginIssuance,
  buildPresentation,
  completeIssuance,
  establishPredicates,
  generateNymSecret,
} from "@ultidem/sdk/credentials/protocol";
import { computeFactId, monthNumber } from "@ultidem/sdk/credentials";
// Test-only issuer: deliberately NOT on the credentials barrel — an RP imports
// the verifying half without the forging half riding along.
import { createTestClientBindingIssuer, createTestIssuer } from "@ultidem/sdk/credentials/issuer-testkit";
import { generateJwsKeyPair, jwsPublicJwk, signJws } from "@ultidem/sdk/suite";
import express from "express";
import {
  IdTokenVerifier,
  PRESENTATION_BODY_LIMIT_BYTES,
  ClientBindingCache,
  PresentationRequestStore,
  appOriginOf,
  factSnapshotFrom,
  presentationBodyLimitErrorHandler,
  verifyPresentation,
} from "./ultidem-verify.js";

// The shared browser client must never render an upstream error description.
{
  let click, message, shown;
  const button = { dataset: {}, closest: () => button };
  const result = { replaceChildren: (child) => { shown = child?.textContent; } };
  const elements = { "ext-signin": button, "ext-result": result, "ext-status": {} };
  const bridge = {
    location: { origin: "http://localhost" },
    addEventListener: (_, handler) => { message = handler; },
    removeEventListener() {},
    postMessage: ({ requestId }) => message({ source: bridge, data: { requestId, type: "ULTIDEM_EXTENSION_INFO" } }),
  };
  runInNewContext(readFileSync(new URL("./public/extension-signin.js", import.meta.url), "utf8"), {
    window: bridge, crypto, setTimeout, clearTimeout,
    document: {
      readyState: "complete",
      addEventListener: (_, handler) => { click = handler; },
      getElementById: (id) => elements[id],
      createElement: () => ({ style: {} }),
    },
    fetch: async () => Response.json({ error_description: "private@example.com" }, { status: 503 }),
  });
  await click({ target: button });
  if (shown !== "Sign-in failed") throw new Error("Expected a fixed sign-in failure message");
}

const now = Math.floor(Date.now() / 1000);
const window = { notBefore: now - 3600, notAfter: now + 30 * 86400 };

// Definitions shaped like the published ones (one.ultidem.com/api/credentials/facts).
const predicate = (name) => ({ name, encoding: "u64", disclosure: "request", kind: "predicate" });
const value = (name, encoding = "utf8") => ({ name, encoding, disclosure: "request", kind: "value" });
const DEFINITIONS = {
  email: {
    v: 1, name: "email", shape: "f1", values: [value("email")],
    expGrid: "month-end-next", validityDays: 30,
    consent: { label: "Verified email address", description: "An email address you have proven you control." },
  },
  age: {
    v: 1, name: "age", shape: "f4", values: ["over_13", "over_16", "over_18", "over_21"].map(predicate),
    expGrid: "year-end-plus-5", validityDays: 1825,
    consent: { label: "Age", description: "That you are older than a threshold." },
  },
  citizen_us: {
    v: 1, name: "citizen_us", shape: "f1", values: [predicate("citizen")],
    expGrid: "year-end-plus-1", validityDays: 365,
    consent: { label: "Citizen of United States of America", description: "United States citizenship." },
  },
  document_identity: {
    v: 1, name: "document_identity", shape: "f4",
    values: [value("given_name"), value("family_name"), value("birthdate"),
      { name: "assurance", encoding: "u64", disclosure: "always", kind: "value" }],
    expGrid: "year-end-plus-1", validityDays: 365,
    consent: { label: "Name and date of birth", description: "From an identity document." },
  },
};
const ids = {};
const served = [];
for (const [name, definition] of Object.entries(DEFINITIONS)) {
  ids[name] = await computeFactId(definition);
  served.push({ factId: ids[name], definition });
}
// A served entry whose document does not hash to its ID must be dropped.
served.push({ factId: ids.age, definition: { ...DEFINITIONS.age, name: "age_forged" } });
const facts = await factSnapshotFrom(served);
if (facts.entry("age_forged", ["over_18"]) !== null) throw new Error("a definition that does not hash to its ID was kept");
console.log("catalog   entry not hashing to its ID dropped");

const identityIssuer = await createTestIssuer({
  issuer: "ultidem-identity", kid: "test-identity", facts: ["identity:core"],
  seed: new Uint8Array(32).fill(1), resolver: facts.resolver, ...window,
});
const emailIssuer = await createTestIssuer({
  issuer: "ultidem-email", kid: "test-email", facts: [ids.email], definitions: { [ids.email]: DEFINITIONS.email },
  seed: new Uint8Array(32).fill(2), resolver: facts.resolver, ...window,
});
const documentIssuer = await createTestIssuer({
  issuer: "ultidem-document", kid: "test-document",
  facts: [ids.age, ids.citizen_us, ids.document_identity],
  definitions: { [ids.age]: DEFINITIONS.age, [ids.citizen_us]: DEFINITIONS.citizen_us, [ids.document_identity]: DEFINITIONS.document_identity },
  seed: new Uint8Array(32).fill(3), resolver: facts.resolver, ...window,
});

// A holder: one nym secret, credentials blind-issued over it. It proves an
// age over 18 and a document name, but holds NO citizenship credential.
const s = generateNymSecret();
const issueTo = async (secret, issuer, fact, established) => {
  const pending = await beginIssuance({ s: secret, fact });
  const response = await issuer.issue({ request: pending.request, established, iat: now });
  const done = await completeIssuance({
    s: secret, pending, response, resolver: facts.resolver,
    issuerPublicKey: issuer.keyPair.publicKey,
  });
  if (!done.ok) throw new Error(`issuance failed: ${done.reason}`);
  return done.credential;
};
const verifiedAt = monthNumber(now);
const credentials = [
  await issueTo(s, identityIssuer, "identity:core", { sidc: "test-sidc", assurance: 1 }),
  await issueTo(s, emailIssuer, ids.email, { v1: "ada@example.com", verified_at: verifiedAt }),
  await issueTo(s, documentIssuer, ids.age, {
    ...establishPredicates(DEFINITIONS.age, ["over_13", "over_16", "over_18"]), verified_at: verifiedAt,
  }),
  await issueTo(s, documentIssuer, ids.document_identity, {
    v1: "ADA", v2: "LOVELACE", v3: "1815-12-10", v4: 3, verified_at: verifiedAt,
  }),
];

const origin = appOriginOf(process.env.APP_BASE_URL ?? "http://localhost:4001");
const issuerKeys = [identityIssuer.record, emailIssuer.record, documentIssuer.record];
// The IdP's client binding, served the way GET /api/oauth/client-binding
// answers — checked for the client credentials, fetched once and cached.
const bindingIdp = await createTestClientBindingIssuer("https://oauth.ultidem.com");
let bindingFetches = 0;
const bindings = new ClientBindingCache({
  issuer: "https://oauth.ultidem.com",
  clientId: "cli_example",
  clientSecret: "s3cret",
  fetchImpl: async (url, init) => {
    bindingFetches += 1;
    const auth = new Headers(init?.headers).get("authorization");
    if (String(url) !== "https://oauth.ultidem.com/api/oauth/client-binding"
      || auth !== `Basic ${Buffer.from("cli_example:s3cret").toString("base64")}`) {
      return new Response(null, { status: 401 });
    }
    // Two origins for one client: the proofs stay bound to the one asking.
    const binding = await bindingIdp.mint({ clientId: "cli_example", origins: [origin, "https://other.example"], exp: now + 86400 });
    return Response.json({ binding, expiresAt: now + 86400 });
  },
});
const store = new PresentationRequestStore({ bindings });
const emailEntry = () => facts.entry("email", ["email"], { maxAgeDays: 365 });

const request = await store.mint(origin, [emailEntry()], facts.resolver);
const built = await buildPresentation({ origin, clientBindingVerified: true, request, credentials, s, now, resolver: facts.resolver });
if (!built.ok) throw new Error(`holder failed: ${built.reason}`);
const body = JSON.stringify(built.presentation);

const accepted = await verifyPresentation({ presentation: body, request: store.take(request.nonce), origin, issuerKeys, facts });
if (!accepted.ok || accepted.email !== "ada@example.com" || accepted.sub !== built.presentation.sub || accepted.assurance !== 1) {
  throw new Error(`expected acceptance, got ${JSON.stringify(accepted)}`);
}
console.log(`accepted  sub=${accepted.sub} email=${accepted.email}`);
if (request.client?.id !== "cli_example" || request.client.issuer !== "https://oauth.ultidem.com") {
  throw new Error(`request carries no client binding: ${JSON.stringify(request.client)}`);
}

if (store.take(request.nonce) !== null) throw new Error("nonce was not single-use");
console.log("replay    nonce consumed");

const elsewhere = await verifyPresentation({ presentation: body, request: { ...request, origin: "https://other.example" }, origin: "https://other.example", issuerKeys, facts });
if (elsewhere.ok) throw new Error("a presentation verified at another origin");
console.log(`elsewhere rejected (${elsewhere.reason})`);

const other = await store.mint(origin, [emailEntry()], facts.resolver);
const otherNonce = await verifyPresentation({ presentation: body, request: store.take(other.nonce), origin, issuerKeys, facts });
if (otherNonce.ok) throw new Error("a presentation verified against another request");
console.log(`other req rejected (${otherNonce.reason})`);

// A holder that declines (or does not hold) the email credential: the
// presentation still verifies — declining is indistinguishable from not
// holding — but the verifier reports the accept-set in `omitted`, and anything
// that depended on it must check that list.
const declinedReq = await store.mint(origin, [emailEntry()], facts.resolver);
const declinedBuilt = await buildPresentation({ origin, clientBindingVerified: true, request: declinedReq, credentials, s, now, declined: [ids.email], resolver: facts.resolver });
if (!declinedBuilt.ok) throw new Error(`holder failed: ${declinedBuilt.reason}`);
const declined = await verifyPresentation({ presentation: declinedBuilt.presentation, request: store.take(declinedReq.nonce), origin, issuerKeys, facts });
if (!declined.ok || declined.email !== null) throw new Error(`expected acceptance without email, got ${JSON.stringify(declined)}`);
if (declined.omitted.length !== 1 || !declined.omitted[0].includes(ids.email)) {
  throw new Error(`expected the email accept-set in omitted, got ${JSON.stringify(declined.omitted)}`);
}
console.log("omitted   declined email reported in omitted, sign-in still ok");

// Verification checks: over 18, US citizen, document name. The holder has
// the first and third; citizenship is omitted, not failed.
const checksReq = await store.mint(origin, [
  facts.entry("age", ["over_18"]),
  facts.entry("citizen_us", ["citizen"]),
  facts.entry("document_identity", ["given_name", "family_name"]),
], facts.resolver);
const checksBuilt = await buildPresentation({ origin, clientBindingVerified: true, request: checksReq, credentials, s, now, resolver: facts.resolver });
if (!checksBuilt.ok) throw new Error(`holder failed: ${checksBuilt.reason}`);
const checks = await verifyPresentation({ presentation: checksBuilt.presentation, request: store.take(checksReq.nonce), origin, issuerKeys, facts });
const byName = Object.fromEntries((checks.credentials ?? []).map((c) => [c.name, c.disclosed]));
if (!checks.ok || byName.age?.over_18 !== 1 || byName.document_identity?.given_name !== "ADA"
  || byName.document_identity?.family_name !== "LOVELACE" || "birthdate" in byName.document_identity
  || byName.citizen_us || checks.omitted.length !== 1 || !checks.omitted[0].includes(ids.citizen_us)) {
  throw new Error(`unexpected check verdicts: ${JSON.stringify(checks)}`);
}
console.log("checks    over_18 + document name proven, birthdate hidden, citizenship omitted");

// An age credential that establishes over_13 only: asking for over_18 yields
// no proof (a predicate is never disclosed as 0), exactly like not holding it.
const s2 = generateNymSecret();
const teen = [
  await issueTo(s2, identityIssuer, "identity:core", { sidc: "test-sidc-2", assurance: 1 }),
  await issueTo(s2, documentIssuer, ids.age, { ...establishPredicates(DEFINITIONS.age, ["over_13"]), verified_at: verifiedAt }),
];
const teenReq = await store.mint(origin, [facts.entry("age", ["over_18"])], facts.resolver);
const teenBuilt = await buildPresentation({ origin, clientBindingVerified: true, request: teenReq, credentials: teen, s: s2, now, resolver: facts.resolver });
if (!teenBuilt.ok) throw new Error(`holder failed: ${teenBuilt.reason}`);
const teenResult = await verifyPresentation({ presentation: teenBuilt.presentation, request: store.take(teenReq.nonce), origin, issuerKeys, facts });
if (!teenResult.ok || teenResult.credentials.length !== 0 || teenResult.omitted.length !== 1) {
  throw new Error(`an unestablished predicate was not omitted: ${JSON.stringify(teenResult)}`);
}
console.log("predicate over_13-only age credential proves nothing about over_18");

// Same pseudonym across two independent presentations at this origin.
const again = await store.mint(origin, [], facts.resolver);
const second = await buildPresentation({ origin, clientBindingVerified: true, request: again, credentials, s, now, resolver: facts.resolver });
const r2 = await verifyPresentation({ presentation: second.presentation, request: store.take(again.nonce), origin, issuerKeys, facts });
if (!r2.ok || r2.sub !== accepted.sub) throw new Error("pseudonym not stable at this origin");
console.log("stable    same sub on a second presentation");
if (bindingFetches !== 1) throw new Error(`client binding fetched ${bindingFetches} times, expected once (cached)`);
console.log("binding   fetched once with the client credentials, then cached");

// A binding for a different issuer than configured is refused at fetch time,
// not shipped to the extension to fail there.
{
  const rogue = new ClientBindingCache({
    issuer: "https://issuer.example.com",
    clientId: "cli_example",
    clientSecret: "s3cret",
    fetchImpl: async () => Response.json({ binding: await bindingIdp.mint({ clientId: "cli_example", origins: [origin] }) }),
  });
  const refused = await rogue.client().then(() => null, (error) => error);
  if (!refused || !/issuer/u.test(refused.message)) throw new Error("a binding from another issuer was accepted");
  console.log("binding   another issuer's binding refused");
}

// The body ceiling, over a real Express stack: express.json enforces it on the
// bytes it reads and raises `entity.too.large`, which without the mapping
// below lands in Express's default handler as an HTML 413 — a shape the
// sign-in client cannot read. Same wiring as server.js.
{
  const app = express();
  // finalhandler prints the stack of anything that reaches it unless env is
  // "test"; the /other case below deliberately reaches it.
  app.set("env", "test");
  app.use(express.json({ limit: PRESENTATION_BODY_LIMIT_BYTES }));
  app.use(presentationBodyLimitErrorHandler);
  app.post("/signin/verify", (req, res) => res.json({ verified: false, reason: "REACHED_HANDLER" }));
  app.post("/other", (req, res) => res.json({ ok: true }));

  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const oversized = JSON.stringify({ presentation: "x".repeat(PRESENTATION_BODY_LIMIT_BYTES) });
  const post = (path, body) =>
    fetch(`${base}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body,
    });

  const tooLarge = await post("/signin/verify", oversized);
  const tooLargeBody = await tooLarge.json();
  if (tooLargeBody.verified !== false || tooLargeBody.reason !== "PRESENTATION_TOO_LARGE") {
    throw new Error(`expected PRESENTATION_TOO_LARGE JSON, got ${JSON.stringify(tooLargeBody)}`);
  }
  console.log("oversize  PRESENTATION_TOO_LARGE (json, not an HTML 413)");

  // Chunked: no Content-Length to consult, so the ceiling can only be
  // enforced on the bytes actually read off the socket.
  const chunk = "x".repeat(8 * 1024);
  const chunked = await fetch(`${base}/signin/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    duplex: "half",
    body: new ReadableStream({
      start(controller) {
        for (let sent = 0; sent < PRESENTATION_BODY_LIMIT_BYTES * 2; sent += chunk.length) {
          controller.enqueue(new TextEncoder().encode(chunk));
        }
        controller.close();
      },
    }),
  });
  const chunkedBody = await chunked.json();
  if (chunkedBody.reason !== "PRESENTATION_TOO_LARGE") {
    throw new Error(`chunked oversize: ${JSON.stringify(chunkedBody)}`);
  }
  console.log("chunked   ceiling holds with no Content-Length to trust");

  const fits = await post("/signin/verify", JSON.stringify({ nonce: "n" }));
  if ((await fits.json()).reason !== "REACHED_HANDLER") {
    throw new Error("a body under the ceiling did not reach the route");
  }

  // Only this route's contract is remapped; anything else keeps Express's
  // own error path.
  const elsewhereTooLarge = await post("/other", oversized);
  if (elsewhereTooLarge.status !== 413) {
    throw new Error(`expected an untouched 413 elsewhere, got ${elsewhereTooLarge.status}`);
  }
  console.log("scoped    other routes keep Express's 413");

  await new Promise((resolve) => server.close(resolve));
}

// --- ID tokens: ML-DSA-87 against the JWKS, nothing else ---------------------
{
  const ISSUER = "https://idp.test";
  const idpKey = generateJwsKeyPair();
  const stranger = generateJwsKeyPair();
  const p256 = (await import("node:crypto")).generateKeyPairSync("ec", { namedCurve: "P-256" });
  const ecJwk = { ...p256.publicKey.export({ format: "jwk" }), kid: idpKey.kid, alg: "ES256", use: "sig" };
  let jwksFetches = 0;
  const fetchImpl = async () => {
    jwksFetches += 1;
    return new Response(JSON.stringify({ keys: [ecJwk, jwsPublicJwk(idpKey.publicKey)] }), { status: 200 });
  };
  const verifier = new IdTokenVerifier({ issuer: ISSUER, jwksUri: `${ISSUER}/jwks`, fetchImpl });
  const b64 = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const t = Math.floor(Date.now() / 1000);
  const claims = { iss: ISSUER, sub: "nym_x", aud: "cli", nonce: "n-1", iat: t, exp: t + 600 };
  const mint = (header, payload, secret = idpKey.secretKey) => {
    const input = `${b64(header)}.${b64(payload)}`;
    return `${input}.${signJws(secret, input)}`;
  };
  const header = { alg: "ML-DSA-87", typ: "JWT", kid: idpKey.kid };
  const options = { audience: "cli", nonce: "n-1" };
  const validToken = mint(header, claims);
  const good = await verifier.verify(validToken, options);
  if (!good.ok || good.claims.sub !== "nym_x") throw new Error(`id_token: ${JSON.stringify(good)}`);
  console.log("id_token  ML-DSA-87 verified against the JWKS");

  const es256Input = `${b64({ alg: "ES256", typ: "JWT", kid: idpKey.kid })}.${b64(claims)}`;
  const es256Sig = (await import("node:crypto")).sign("sha256", Buffer.from(es256Input), { key: p256.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
  const refusals = [
    [`${es256Input}.${es256Sig}`, "TOKEN_ALG_UNSUPPORTED", "ES256 by a key the JWKS lists"],
    [`${b64({ alg: "none", kid: idpKey.kid })}.${b64(claims)}.`, "TOKEN_ALG_UNSUPPORTED", "alg none"],
    [mint(header, claims, stranger.secretKey), "TOKEN_SIGNATURE_INVALID", "another key's signature"],
    [mint({ ...header, kid: stranger.kid }, claims, stranger.secretKey), "TOKEN_KEY_UNKNOWN", "a kid not in the set"],
    [mint(header, { ...claims, aud: "other" }), "TOKEN_AUDIENCE_MISMATCH", "another client's token"],
    [mint(header, { ...claims, iss: "https://evil.test" }), "TOKEN_ISSUER_MISMATCH", "another issuer"],
    [mint(header, { ...claims, exp: t - 3600 }), "TOKEN_EXPIRED", "expired"],
    [mint({ ...header, typ: "at+jwt" }, claims), "TOKEN_TYPE_MISMATCH", "an access token as an id_token"],
    [mint(header, { ...claims, nonce: undefined }), "TOKEN_NONCE_MISMATCH", "missing nonce claim"],
    [validToken, "TOKEN_AUDIENCE_MISMATCH", "missing audience option", { nonce: options.nonce }],
    [validToken, "TOKEN_NONCE_MISMATCH", "missing nonce option", { audience: options.audience }],
    [validToken, "TOKEN_NONCE_MISMATCH", "wrong nonce", { ...options, nonce: "n-2" }],
  ];
  for (const [token, reason, what, expected = options] of refusals) {
    const result = await verifier.verify(token, expected);
    if (result.ok || result.reason !== reason) throw new Error(`${what}: expected ${reason}, got ${JSON.stringify(result)}`);
  }
  console.log(`id_token  refused: ${refusals.map(([, , what]) => what).join("; ")}`);

  const down = new IdTokenVerifier({ issuer: ISSUER, jwksUri: `${ISSUER}/jwks`, fetchImpl: async () => new Response("", { status: 503 }) });
  if ((await down.verify(validToken, options)).reason !== "JWKS_UNAVAILABLE") throw new Error("JWKS down did not fail closed");
  console.log(`id_token  JWKS unreachable fails closed (${jwksFetches} JWKS fetches above)`);
}

console.log("smoke OK");
