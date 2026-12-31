/**
 * Offline smoke test: starts the sidecar on a random port with a local
 * discovery document of test-only issuers and a local fact catalogue, builds
 * request entries through /entries, builds a presentation from a fake holder,
 * and checks /verify accepts it (email by its definition's value name),
 * reports a declined fact in `omitted`, rejects a wrong origin, an unknown
 * fact name and an oversized body unread, that /token verifies an
 * ML-DSA-87 id_token against a local JWKS and refuses an ES256 one, and that
 * the DEFAULT bind is loopback. Run: `npm run smoke`.
 */
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtemp, writeFile } from "node:fs/promises";
import { networkInterfaces, tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { PRESENTATION_VERSION, computeFactId, monthNumber } from "@ultidem/sdk/credentials";
import {
  beginIssuance,
  buildPresentation,
  completeIssuance,
  establishPredicates,
  generateNymSecret,
} from "@ultidem/sdk/credentials/protocol";
// Test-only issuer: deliberately NOT on the credentials barrel — an RP imports
// the verifying half without the forging half riding along.
import { createTestClientBindingIssuer, createTestIssuer } from "@ultidem/sdk/credentials/issuer-testkit";
import { generateJwsKeyPair, jwsPublicJwk, signJws } from "@ultidem/sdk/suite";
import { factSnapshotFrom } from "./ultidem-verify.js";

const now = Math.floor(Date.now() / 1000);
const window = { notBefore: now - 3600, notAfter: now + 30 * 86400 };

// Definitions shaped like the published ones (one.ultidem.com/api/credentials/facts).
const DEFINITIONS = {
  email: {
    v: 1, name: "email", shape: "f1",
    values: [{ name: "email", encoding: "utf8", disclosure: "request", kind: "value" }],
    expGrid: "month-end-next", validityDays: 30,
    consent: { label: "Verified email address", description: "An email address you have proven you control." },
  },
  age: {
    v: 1, name: "age", shape: "f4",
    values: ["over_13", "over_16", "over_18", "over_21"].map((name) => ({ name, encoding: "u64", disclosure: "request", kind: "predicate" })),
    expGrid: "year-end-plus-5", validityDays: 1825,
    consent: { label: "Age", description: "That you are older than a threshold." },
  },
};
const ids = {};
const catalogue = [];
for (const [name, definition] of Object.entries(DEFINITIONS)) {
  ids[name] = await computeFactId(definition);
  catalogue.push({ factId: ids[name], definition });
}
// The holder's and test issuers' resolver: the same definitions.
const { resolver } = await factSnapshotFrom(catalogue);

const identityIssuer = await createTestIssuer({
  issuer: "ultidem-identity", kid: "test-identity", facts: ["identity:core"],
  seed: new Uint8Array(32).fill(1), resolver, ...window,
});
const factIssuer = await createTestIssuer({
  issuer: "ultidem-email", kid: "test-facts", facts: [ids.email, ids.age],
  definitions: { [ids.email]: DEFINITIONS.email, [ids.age]: DEFINITIONS.age },
  seed: new Uint8Array(32).fill(2), resolver, ...window,
});

const dir = await mkdtemp(join(tmpdir(), "ultidem-verifier-"));
const keysFile = join(dir, "issuers.json");
await writeFile(keysFile, JSON.stringify({
  v: PRESENTATION_VERSION, ciphersuite: "BLS12-381-SHA-256", signerNymEntropy: "1", pseudonymDst: "ULTIDEM-NYM-V1",
  keys: [identityIssuer.record, factIssuer.record],
}));
// Same shape as GET https://one.ultidem.com/api/credentials/facts.
const factsFile = join(dir, "facts.json");
await writeFile(factsFile, JSON.stringify({ facts: catalogue }));

const s = generateNymSecret();
const verifiedAt = monthNumber(now);
const credentials = [];
for (const [issuer, fact, established] of [
  [identityIssuer, "identity:core", { sidc: "test-sidc", assurance: 1 }],
  [factIssuer, ids.email, { v1: "ada@example.com", verified_at: verifiedAt }],
  [factIssuer, ids.age, { ...establishPredicates(DEFINITIONS.age, ["over_13", "over_16", "over_18"]), verified_at: verifiedAt }],
]) {
  const pending = await beginIssuance({ s, fact });
  const response = await issuer.issue({ request: pending.request, established, iat: now });
  const done = await completeIssuance({ s, pending, response, resolver, issuerPublicKey: issuer.keyPair.publicKey });
  if (!done.ok) throw new Error(`issuance failed: ${done.reason}`);
  credentials.push(done.credential);
}

// The IdP's token-signing key and its JWKS, served locally.
const TOKEN_ISSUER = "https://oauth.ultidem.com";
const idpKey = generateJwsKeyPair();
const jwksServer = createServer((req, res) => {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ keys: [jwsPublicJwk(idpKey.publicKey)] }));
});
await new Promise((ok) => jwksServer.listen(0, "127.0.0.1", ok));
const jwksUri = `http://127.0.0.1:${jwksServer.address().port}/jwks`;

const port = 4100 + Math.floor(Math.random() * 1000);
// The default bind is part of what this asserts, so HOST must be absent from
// the CHILD's environment — not merely unset by this file. An ambient
// HOST=0.0.0.0 in the caller's shell (or in a compose/CI env) would otherwise
// be inherited and quietly turn the loopback assertion below into a test of
// whatever that shell happened to export.
const childEnv = {
  ...process.env, PORT: String(port), ULTIDEM_ISSUER_KEYS_FILE: keysFile, ULTIDEM_FACTS_FILE: factsFile,
  ULTIDEM_ISSUER_URI: TOKEN_ISSUER, ULTIDEM_JWKS_URI: jwksUri,
};
delete childEnv.HOST;
const child = spawn(process.execPath, ["server.js"], {
  env: childEnv,
  stdio: ["ignore", "inherit", "inherit"],
});
try {
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`${base}/healthz`)).ok) break; } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }

  for (const path of ["/token", "/entries", "/verify"]) {
    for (const body of ["{", "null", "[]", "{}"]) {
      const headers = { "content-type": "application/json" };
      const response = await fetch(base + path, { method: "POST", headers, body });
      if (response.status !== 400 || !(await fetch(base + "/healthz")).ok) throw new Error(path + " malformed input");
    }
  }

  const post = (path, body) => fetch(`${base}${path}`, {
    method: "POST", headers: { "content-type": "application/json", cookie: "stray=%" }, body: JSON.stringify(body),
  }).then((r) => r.json());

  // The RP asks for facts by their published names; the sidecar answers with
  // the wire entries (fact IDs + slot names) for its request.
  const entries = await post("/entries", { entries: [
    { fact: "email", disclose: ["email"], maxAgeDays: 365 },
    { fact: "age", disclose: ["over_18"] },
  ] });
  if (!entries.ok || entries.credentials[0].facts[0] !== ids.email || entries.credentials[0].disclose[0] !== "v1"
    || entries.credentials[1].disclose[0] !== "v3") {
    throw new Error(`entries: ${JSON.stringify(entries)}`);
  }
  console.log("entries   email + over_18 resolved to fact IDs and slots");
  const unknown = await post("/entries", { entries: [{ fact: "shoe_size", disclose: ["size"] }] });
  if (unknown.ok || unknown.reason !== "UNKNOWN_FACT") throw new Error(`unknown fact: ${JSON.stringify(unknown)}`);
  console.log(`entries   unknown fact refused (${unknown.reason})`);

  // The request the RP mints and stores: its origin, its client binding
  // (fetched from the IdP with the client credentials), a fresh nonce.
  const origin = "http://localhost:4003";
  const idp = await createTestClientBindingIssuer("https://oauth.ultidem.com");
  // Two origins for one client, so the wrong-origin case below is refused by
  // the proofs' origin binding, not by the client binding.
  const client = await idp.client({ clientId: "cli_example", origins: [origin, "https://other.example"] });
  const mint = () => ({
    v: PRESENTATION_VERSION, origin, client, nonce: randomBytes(32).toString("base64url"),
    credentials: entries.credentials,
  });

  const request = mint();
  const built = await buildPresentation({ origin, clientBindingVerified: true, request, credentials, s, now, resolver });
  if (!built.ok) throw new Error(`holder failed: ${built.reason}`);

  const ok = await post("/verify", { request, presentation: built.presentation, origin, now });
  const age = ok.credentials?.find((c) => c.name === "age");
  if (!ok.ok || ok.sub !== built.presentation.sub || ok.email !== "ada@example.com" || ok.assurance !== 1
    || age?.disclosed.over_18 !== 1 || ok.omitted.length !== 0) {
    throw new Error(`expected acceptance: ${JSON.stringify(ok)}`);
  }
  console.log(`accepted  sub=${ok.sub} email=${ok.email} over_18=${age.disclosed.over_18}`);

  const declinedReq = mint();
  const declinedBuilt = await buildPresentation({ origin, clientBindingVerified: true, request: declinedReq, credentials, s, now, declined: [ids.email], resolver });
  if (!declinedBuilt.ok) throw new Error(`holder failed: ${declinedBuilt.reason}`);
  const declined = await post("/verify", { request: declinedReq, presentation: declinedBuilt.presentation, origin });
  if (!declined.ok || declined.email !== null || declined.omitted.length !== 1 || !declined.omitted[0].includes(ids.email)) {
    throw new Error(`expected email in omitted: ${JSON.stringify(declined)}`);
  }
  console.log("omitted   declined email reported, sign-in still ok");

  const bad = await post("/verify", { request: { ...request, origin: "https://other.example" }, presentation: built.presentation, origin: "https://other.example" });
  if (bad.ok) throw new Error("verified at another origin");
  console.log(`elsewhere rejected (${bad.reason})`);

  // Tokens: ML-DSA-87 against the IdP's JWKS; ES256 is never accepted.
  const b64 = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const claims = { iss: TOKEN_ISSUER, sub: ok.sub, aud: "cli_example", nonce: "n-1", iat: now, exp: now + 600 };
  const input = `${b64({ alg: "ML-DSA-87", typ: "JWT", kid: idpKey.kid })}.${b64(claims)}`;
  const signed = `${input}.${signJws(idpKey.secretKey, input)}`;
  const requestBody = { token: signed, audience: "cli_example", nonce: "n-1" };
  const token = await post("/token", requestBody);
  if (!token.ok || token.claims.sub !== ok.sub || token.callerMustCheck?.length !== 0) throw new Error(`token: ${JSON.stringify(token)}`);
  console.log("token     ML-DSA-87 id_token verified against the JWKS");

  // Omit checks deliberately to verify the reminders returned to the caller.
  const audienceOnly = await post("/token", { token: signed, audience: "cli_example" });
  if (!audienceOnly.ok || JSON.stringify(audienceOnly.callerMustCheck) !== '["nonce"]') throw new Error("missing nonce reminder");
  const delegated = await post("/token", { token: signed });
  if (!delegated.ok || JSON.stringify(delegated.callerMustCheck) !== '["audience","nonce"]') throw new Error("missing caller checks");

  const p256 = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const esInput = `${b64({ alg: "ES256", typ: "JWT", kid: idpKey.kid })}.${b64(claims)}`;
  const esSig = sign("sha256", Buffer.from(esInput), { key: p256.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
  const es256 = await post("/token", { ...requestBody, token: `${esInput}.${esSig}` });
  if (es256.ok || es256.reason !== "TOKEN_ALG_UNSUPPORTED") throw new Error(`ES256 token: ${JSON.stringify(es256)}`);
  const otherAud = await post("/token", { ...requestBody, audience: "cli_other" });
  if (otherAud.ok || otherAud.reason !== "TOKEN_AUDIENCE_MISMATCH") throw new Error(`audience: ${JSON.stringify(otherAud)}`);
  const asAccess = await post("/token", { ...requestBody, typ: "at+jwt" });
  if (asAccess.ok || asAccess.reason !== "TOKEN_TYPE_MISMATCH") throw new Error(`typ: ${JSON.stringify(asAccess)}`);
  console.log(`token     refused: ES256 (${es256.reason}), another audience, an id_token as an access token`);
  const nonceBad = await post("/token", { ...requestBody, nonce: "n-2" });
  if (nonceBad.ok || nonceBad.reason !== "TOKEN_NONCE_MISMATCH") throw new Error(`nonce: ${JSON.stringify(nonceBad)}`);
  const nonceType = await post("/token", { ...requestBody, nonce: 7 });
  if (nonceType.ok || nonceType.reason !== "INVALID_REQUEST") throw new Error(`nonce type: ${JSON.stringify(nonceType)}`);
  console.log("token     nonce: a match verifies; another is refused (TOKEN_NONCE_MISMATCH)");

  const big = await fetch(`${base}/verify`, { method: "POST", headers: { "content-type": "application/json" }, body: "x".repeat(100 * 1024) }).then((r) => r.json());
  if (big.reason !== "PRESENTATION_TOO_LARGE") throw new Error(`oversize: ${JSON.stringify(big)}`);
  console.log("oversize  rejected unread");

  // The default bind is loopback: this process is the RP's trust root and has
  // no authentication of its own, so reaching it off-box must be a deliberate
  // HOST=0.0.0.0 (what each example's docker-compose.yml sets). HOST was
  // stripped from the child's environment above, so this is the default.
  const external = Object.values(networkInterfaces())
    .flat()
    .find((i) => i && i.family === "IPv4" && !i.internal)?.address;
  if (external) {
    let reachable = false;
    try {
      await fetch(`http://${external}:${port}/healthz`, { signal: AbortSignal.timeout(2000) });
      reachable = true;
    } catch { /* refused / unreachable — the point */ }
    if (reachable) throw new Error(`default HOST exposed the sidecar on ${external}:${port}`);
    console.log(`default bind is loopback (${external}:${port} refused)`);
  } else {
    console.log("default bind: no non-loopback IPv4 to probe, skipped");
  }
  console.log("smoke OK");
} finally {
  child.kill();
  jwksServer.close();
}
