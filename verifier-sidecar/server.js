/**
 * Ultidem presentation verifier — a loopback sidecar.
 *
 * The direct sign-in is verified OFFLINE with BBS proofs over
 * BLS12-381. This process uses
 * `@ultidem/sdk` (Node). A relying party written in Python, Go, Java, PHP,
 * Ruby or .NET runs this process next to itself and asks it to verify; the
 * RP still mints the request, keeps the single-use nonce, and owns the
 * session. The sidecar holds no state beyond the cached issuer keys and fact
 * definitions.
 *
 *   POST /entries  { entries: [{ fact, disclose?, maxAgeDays? }] }
 *                  → { ok: true, credentials: [<request entry>…] } | { ok: false, reason }
 *   POST /verify   { request, presentation, origin, now? }
 *                  → { ok: true, sub, assurance, email, credentials, omitted } | { ok: false, reason }
 *   POST /token    { token, audience?, nonce?, typ? }
 *                  → { ok: true, claims, callerMustCheck } | { ok: false, reason }
 *   GET  /healthz  → { ok: true, issuer, keys: <count>, facts: <count> }
 *
 * `/token` checks one of the IdP's tokens: an id_token (`typ` "JWT", the
 * default) or an access token (`typ` "at+jwt"). Ultidem signs them with
 * ML-DSA-87 (`alg: "ML-DSA-87"`, `kty: "AKP"` keys) and nothing
 * classical beside it, which most JOSE libraries do not verify yet; the
 * non-Node examples hand the token here instead. Any other `alg` is refused
 * (`TOKEN_ALG_UNSUPPORTED`). `audience` is the RP's client_id; `nonce`, when
 * given, the nonce its authorization request carried (`TOKEN_NONCE_MISMATCH`
 * when the id_token's differs or is missing); the issuer is
 * this sidecar's own `ULTIDEM_ISSUER_URI`, and the keys come from the
 * `jwks_uri` of its discovery document (or `ULTIDEM_JWKS_URI`).
 *
 * Facts (email, age, a citizenship, a document name) are named on the wire by
 * the digest of their definition document. `/entries` turns a fact's
 * published `name` and value names (`email`, `over_18`, `given_name`) into
 * the request entry the RP puts in its request's `credentials`, using the
 * published definitions, each REHASHED to its ID on load — the same
 * `facts.entry(...)` the Node examples call in-process.
 *
 * `request` is the RP's OWN stored copy (never taken from the page);
 * `presentation` is the JSON object or string the page relayed from the
 * extension; `origin` is the RP's canonical origin, which must equal
 * `request.origin`. Reason codes are the SDK's, unchanged.
 *
 * Bind this to loopback or a private network only: anyone who can reach it
 * can spend verifier CPU (each proof is ~35 ms of pairing arithmetic). Your app
 * trusts the verdict and presentations can contain personal data. Protect
 * the connection as you would a database connection.
 */
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { createServer } from "node:http";
import { fetchCredentialIssuerKeys, parseDiscoveryDocument } from "@ultidem/sdk/credentials";
// A byte-identical copy of node-express/ultidem-verify.js (see
// scripts/check-shared-copies.sh): the fact catalogue and the verifier the
// Node examples use in-process.
import { ageEntry } from "./age-check.js";
import { FactCatalog, IdTokenVerifier, factSnapshotFrom, verifyPresentation } from "./ultidem-verify.js";

const issuer = process.env.ULTIDEM_ISSUER_URI ?? "https://oauth.ultidem.com";
const port = Number(process.env.PORT ?? 4100);
// Loopback by default: this process is the RP's trust root for sign-in and
// holds no authentication of its own, so the safe default is "reachable only
// from this machine". Exposing it is an explicit act — each example's
// docker-compose.yml sets HOST=0.0.0.0 for the container, where the service is
// reachable only on the compose network.
const host = process.env.HOST ?? "127.0.0.1";
const keyTtlMs = Number(process.env.ISSUER_KEYS_TTL_SECONDS ?? 600) * 1000;
// Optional: a local discovery document instead of the issuer's (smoke tests,
// an IdP under development). Same shape, same validation.
const keysFile = process.env.ULTIDEM_ISSUER_KEYS_FILE;
// The published fact definitions, or a local `{ facts: [{ factId, definition }] }`
// file in the same shape (smoke tests, or an RP that pins the facts it asks
// for). Either way each definition is rehashed to its ID and a mismatch dropped.
const factsUrl = process.env.ULTIDEM_FACTS_URL ?? "https://one.ultidem.com/api/credentials/facts";
const factsFile = process.env.ULTIDEM_FACTS_FILE;
// Where the IdP's token-signing keys are. Unset: the `jwks_uri` of the
// issuer's discovery document, whose `issuer` must equal ULTIDEM_ISSUER_URI.
const jwksUriSetting = process.env.ULTIDEM_JWKS_URI;
// Wire-contract ceiling (64 KB) plus the envelope around it.
const MAX_BODY_BYTES = 96 * 1024;
// A v2 presentation request carries at most 8 entries.
const MAX_ENTRIES = 8;

let document = null;
let fetchedAt = 0;
async function issuerKeys() {
  if (!document || Date.now() - fetchedAt > keyTtlMs) {
    try {
      document = keysFile ? await loadKeysFile(keysFile) : await fetchCredentialIssuerKeys({ issuer });
      fetchedAt = Date.now();
    } catch (err) {
      // Keep a previously fetched document through an outage (keys rotate
      // with overlapping windows); with none, fail closed.
      if (!document || Date.now() - fetchedAt > 2 * keyTtlMs) throw err;
      console.warn(`issuer key refresh failed, serving cached: ${err.message}`);
    }
  }
  return document.keys;
}

async function loadKeysFile(path) {
  const parsed = parseDiscoveryDocument(JSON.parse(await readFile(path, "utf8")));
  if (!parsed.ok) throw new Error(`${path}: ${parsed.reason}`);
  return parsed.document;
}

// Definitions are immutable by construction (the id IS the hash), so a pinned
// file is loaded once; the published list is refreshed like the issuer keys.
const factCatalog = factsFile ? null : new FactCatalog(factsUrl, { ttlMs: keyTtlMs });
let pinnedFacts = null;
async function factSnapshot() {
  if (factCatalog) return factCatalog.snapshot();
  pinnedFacts ??= readFile(factsFile, "utf8").then((raw) => {
    const body = JSON.parse(raw);
    if (!Array.isArray(body?.facts)) throw new Error(`${factsFile}: no "facts" array`);
    return factSnapshotFrom(body.facts);
  });
  try {
    return await pinnedFacts;
  } catch (err) {
    pinnedFacts = null;
    throw err;
  }
}

let tokenVerifier = null;
async function tokens() {
  if (tokenVerifier) return tokenVerifier;
  let jwksUri = jwksUriSetting;
  if (!jwksUri) {
    const res = await fetch(`${issuer}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(5000) });
    if (!res.ok) throw new Error(`discovery ${res.status}`);
    const discovery = await res.json();
    if (discovery?.issuer !== issuer || typeof discovery.jwks_uri !== "string") throw new Error("discovery names another issuer or no jwks_uri");
    jwksUri = discovery.jwks_uri;
  }
  tokenVerifier = new IdTokenVerifier({ issuer, jwksUri, ttlMs: keyTtlMs });
  return tokenVerifier;
}

const json = (res, status, body) => {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
};

const readBody = (req) =>
  new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let oversized = false;
    req.on("data", (chunk) => {
      if (oversized) return; // keep draining so the rejection can be sent
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        oversized = true;
        chunks.length = 0;
        reject(Object.assign(new Error("body too large"), { code: "PRESENTATION_TOO_LARGE" }));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => { if (!oversized) resolve(Buffer.concat(chunks).toString("utf8")); });
    req.on("error", reject);
  });

async function readJson(req, res) {
  if (req.headers["content-type"]?.split(";")[0].trim().toLowerCase() !== "application/json")
    return json(res, 415, { ok: false, reason: "INVALID_REQUEST" });
  try {
    const body = JSON.parse(await readBody(req));
    if (typeof body === "object" && body !== null && !Array.isArray(body)) return body;
    json(res, 400, { ok: false, reason: "INVALID_REQUEST" });
  } catch (err) {
    json(res, err.code === "PRESENTATION_TOO_LARGE" ? 200 : 400, { ok: false, reason: err.code === "PRESENTATION_TOO_LARGE" ? err.code : "MALFORMED_PRESENTATION" });
  }
  return null;
}

export async function handle(req, res) {
  if (req.method === "GET" && req.url === "/healthz") {
    let keys;
    try {
      keys = await issuerKeys();
    } catch (err) {
      return json(res, 503, { ok: false, reason: "ISSUER_KEYS_UNAVAILABLE", detail: err.message });
    }
    try {
      const facts = await factSnapshot();
      return json(res, 200, { ok: true, issuer, keys: keys.length, facts: facts.resolver.factIds().length });
    } catch (err) {
      return json(res, 503, { ok: false, reason: "FACT_DEFINITIONS_UNAVAILABLE", detail: err.message });
    }
  }

  if (req.method === "POST" && req.url === "/entries") {
    const body = await readJson(req, res);
    if (!body) return;
    const wanted = body.entries;
    if (!Array.isArray(wanted) || wanted.length > MAX_ENTRIES) {
      return json(res, 400, { ok: false, reason: "INVALID_REQUEST" });
    }
    let facts;
    try {
      facts = await factSnapshot();
    } catch {
      return json(res, 200, { ok: false, reason: "FACT_DEFINITIONS_UNAVAILABLE" });
    }
    const credentials = [];
    for (const want of wanted) {
      const disclose = want?.disclose ?? [];
      if (typeof want?.fact !== "string" || !Array.isArray(disclose) || !disclose.every((d) => typeof d === "string")
        || (want.maxAgeDays !== undefined && !Number.isSafeInteger(want.maxAgeDays))) {
        return json(res, 400, { ok: false, reason: "INVALID_REQUEST" });
      }
      if (want.allowLowAge !== undefined && (typeof want.allowLowAge !== "boolean" ||
          want.fact !== "age" || disclose.length !== 1 || disclose[0] !== "over_18" || want.maxAgeDays !== undefined)) {
        return json(res, 400, { ok: false, reason: "INVALID_REQUEST" });
      }
      const entry = want.allowLowAge ? ageEntry(facts, true)
        : facts.entry(want.fact, disclose, { maxAgeDays: want.maxAgeDays });
      // No published definition by that name, or one without those values.
      if (!entry) return json(res, 200, { ok: false, reason: "UNKNOWN_FACT", fact: want.fact });
      credentials.push(entry);
    }
    return json(res, 200, { ok: true, credentials });
  }

  if (req.method === "POST" && req.url === "/token") {
    const body = await readJson(req, res);
    if (!body) return;
    if (typeof body.token !== "string" || (body.audience !== undefined && typeof body.audience !== "string")
      || (body.nonce !== undefined && typeof body.nonce !== "string")
      || (body.typ !== undefined && body.typ !== "JWT" && body.typ !== "at+jwt")) {
      return json(res, 400, { ok: false, reason: "INVALID_REQUEST" });
    }
    let verifier;
    try {
      verifier = await tokens();
    } catch {
      return json(res, 200, { ok: false, reason: "JWKS_UNAVAILABLE" });
    }
    const result = await verifier.verify(body.token, {
      ...(body.audience === undefined ? { skipAudienceCheck: true } : { audience: body.audience }),
      ...(body.nonce === undefined ? { skipNonceCheck: true } : { nonce: body.nonce }),
      ...(body.typ === undefined ? {} : { typ: body.typ }),
    });
    if (!result.ok) {
      console.warn(`token rejected: ${result.reason}`);
      return json(res, 200, result);
    }
    const callerMustCheck = [];
    if (body.audience === undefined) callerMustCheck.push("audience");
    if (body.nonce === undefined && body.typ !== "at+jwt") callerMustCheck.push("nonce");
    return json(res, 200, { ok: true, claims: result.claims, callerMustCheck });
  }

  if (req.method !== "POST" || req.url !== "/verify") {
    return json(res, 404, { ok: false, reason: "NOT_FOUND" });
  }

  const body = await readJson(req, res);
  if (!body) return;
  if (typeof body.origin !== "string") {
    return json(res, 400, { ok: false, reason: "INVALID_REQUEST" });
  }

  let keys;
  try {
    keys = await issuerKeys();
  } catch {
    return json(res, 200, { ok: false, reason: "ISSUER_KEYS_UNAVAILABLE" });
  }
  let facts;
  try {
    facts = await factSnapshot();
  } catch {
    return json(res, 200, { ok: false, reason: "FACT_DEFINITIONS_UNAVAILABLE" });
  }

  const result = await verifyPresentation({
    presentation: body.presentation,
    request: body.request,
    origin: body.origin,
    issuerKeys: keys,
    facts,
    ...(Number.isSafeInteger(body.now) ? { now: body.now } : {}),
  });
  if (!result.ok) console.warn(`rejected: ${result.reason}`);
  json(res, 200, result);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const server = createServer((req, res) => {
    handle(req, res).catch(() => json(res, 500, { ok: false, reason: "INTERNAL_ERROR" }));
  });

  server.listen(port, host, () => {
    console.log(`One presentation verifier on http://${host}:${port} (${keysFile ? `keys from ${keysFile}` : `issuer ${issuer}`}; facts from ${factsFile ?? factsUrl})`);
    issuerKeys().then(
      (keys) => console.log(`issuer keys loaded: ${keys.length}`),
      (err) => console.warn(`issuer keys not yet available: ${err.message} (will retry per request)`),
    );
    factSnapshot().then(
      (facts) => console.log(`fact definitions loaded: ${facts.resolver.factIds().length}`),
      (err) => console.warn(`fact definitions not yet available: ${err.message} (will retry per request)`),
    );
  });
}
