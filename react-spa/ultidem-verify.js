/**
 * Direct sign-in, server side.
 *
 * A sign-in is an anonymous-credential PRESENTATION: the user's extension
 * proves, in zero knowledge, that it holds credentials issued by Ultidem, and
 * discloses only what this site asked for. The subject this site receives is
 * a pseudonym for this app's OAuth CLIENT (`sub = "nym_…"`) — the same value
 * the OAuth redirect flow yields, the same on every origin the client's
 * redirect URIs name, and different at every other app.
 *
 * The relying party does two things:
 *   1. mints a presentation request carrying a fresh,
 *      single-use nonce and its CLIENT BINDING, and keeps its OWN copy — the
 *      request hash is bound into every proof. The binding is a JWS the IdP
 *      signs listing this client's origins; the extension checks it before it
 *      will compute the user's pseudonym for this client. `ClientBindingCache`
 *      fetches it with the client credentials and keeps it for a day;
 *   2. verifies the presentation OFFLINE with `verifySignInPresentationWithProvenance` from
 *      `@ultidem/sdk/credentials`, against the issuer keys published at
 *      `{issuer}/.well-known/ultidem-credential-issuers`.
 *
 * Requests use the digest of each fact definition. Check each definition
 * against its ID before resolving human names to the slots signed by the
 * issuer. Use a trusted catalogue or pin known definitions.
 *
 * Tokens. The IdP signs id_tokens and access tokens with ML-DSA-87
 * (`alg: "ML-DSA-87"`, keys published as `kty: "AKP"` JWKs), and
 * nothing classical beside it. `IdTokenVerifier` checks one against the
 * IdP's JWKS with `@ultidem/sdk/oidc` and refuses any other `alg`, so an
 * example never depends on a JOSE library knowing ML-DSA.
 *
 * Proof checks run locally. Refreshing the cached issuer keys, definitions,
 * client binding and JWKS requires network access.
 *
 * ONE identical copy of this file lives in each Node example (node-express,
 * react-spa, spa-vanilla-pkce, tor-onion) and in verifier-sidecar, which uses
 * its fact catalogue and verifier for the non-Node examples, so each stays
 * self-contained.
 * `scripts/check-shared-copies.sh` (run in CI) fails if the copies ever drift;
 * edit node-express's and run it with `--fix` to copy it across.
 */
import { randomBytes } from "node:crypto";
import {
  IDENTITY_CREDENTIAL_TYPE,
  PRESENTATION_VERSION,
  canonicalOrigin,
  createVerifiedSchemaResolver,
  decodeClientBinding,
  fetchClientBinding,
  fetchCredentialIssuerKeys,
  parseAndAddressFactDefinition,
  slotDisplayName,
  validatePresentationRequest,
  valueSlotName,
  verifySignInPresentationWithProvenance,
} from "@ultidem/sdk/credentials";
import { createIdTokenVerifier } from "@ultidem/sdk/oidc";

/**
 * Request-body ceiling for POST /signin/verify, in bytes: the wire
 * contract's 64 KB presentation ceiling plus envelope slack. An oversized
 * body is rejected before any cryptography.
 */
export const PRESENTATION_BODY_LIMIT_BYTES = 80 * 1024;

/**
 * Express error middleware for the ceiling above (the Express ports —
 * node-express, tor-onion — mount it right after `express.json`; the plain
 * node:http ports bound the stream themselves and never reach this).
 *
 * `express.json({ limit })` enforces the ceiling on the bytes actually read
 * and then raises `entity.too.large`, which by default lands in Express's
 * generic error handler as an HTML 413. POST /signin/verify speaks exactly one
 * JSON shape, and a client that gets HTML back cannot tell an oversized
 * presentation from a broken server — so map it to the wire contract's reason
 * code. Everything else is re-thrown.
 */
export function presentationBodyLimitErrorHandler(err, req, res, next) {
  if (err && err.type === "entity.too.large" && req.path === "/signin/verify") {
    res.json({ verified: false, reason: "PRESENTATION_TOO_LARGE" });
    return;
  }
  next(err);
}

/** A ≥128-bit, printable-ASCII, single-use nonce (43 chars base64url). */
export function mintNonce() {
  return randomBytes(32).toString("base64url");
}

/**
 * This app's client binding (see the header), fetched from
 * `{issuer}/api/oauth/client-binding` with the client credentials and cached
 * until an hour before it expires. A refresh that fails keeps serving the
 * cached binding while it is still valid.
 */
export class ClientBindingCache {
  #issuer;
  #clientId;
  #clientSecret;
  #fetch;
  #cached = null;
  #pending = null;

  constructor({ issuer, clientId, clientSecret, fetchImpl }) {
    this.#issuer = issuer.replace(/\/+$/u, "");
    this.#clientId = clientId;
    this.#clientSecret = clientSecret;
    this.#fetch = fetchImpl;
  }

  /** The request's `client` member: `{ issuer, id, binding }`. */
  async client() {
    const now = Math.floor(Date.now() / 1000);
    if (this.#cached && this.#cached.expiresAt - 3600 > now) return this.#cached.client;
    this.#pending ??= this.#load().finally(() => {
      this.#pending = null;
    });
    try {
      return await this.#pending;
    } catch (error) {
      if (this.#cached && this.#cached.expiresAt - 60 > now) return this.#cached.client;
      throw error;
    }
  }

  async #load() {
    const { binding, expiresAt } = await fetchClientBinding({
      issuer: this.#issuer,
      clientId: this.#clientId,
      clientSecret: this.#clientSecret,
      ...(this.#fetch ? { fetchImpl: this.#fetch } : {}),
    }).catch(error => {
      if (error.message === "client binding invalid") throw new Error("Invalid client binding for this issuer or client", { cause: error });
      throw error;
    });
    const iss = decodeClientBinding(binding)?.payload.iss;
    if (iss !== this.#issuer) {
      throw new Error(`client binding names issuer ${iss}, expected ${this.#issuer} — check ULTIDEM_ISSUER_URI`);
    }
    const client = { issuer: iss, id: this.#clientId, binding };
    this.#cached = { client, expiresAt };
    return client;
  }
}

/**
 * Pending presentation requests, keyed by nonce. One entry per sign-in
 * attempt; taken (deleted) exactly once at verification so a presentation
 * can never be replayed here. Swap for Redis when running more than one
 * instance.
 */
export class PresentationRequestStore {
  #entries = new Map();
  #ttlMs;

  #bindings;

  /** `bindings` supplies the client member (a `ClientBindingCache`). */
  constructor({ bindings, ttlMs = 5 * 60 * 1000 }) {
    this.#bindings = bindings;
    this.#ttlMs = ttlMs;
  }

  /**
   * Build and remember a request for `origin`. `credentials` is the list of
   * entries to ask for (build them with `FactSnapshot.entry`); `identity:core`
   * is implied and must not be listed. `resolver` answers for every fact
   * named. Throws if the request does not validate — a bug in the caller,
   * never user input — or if the client binding cannot be fetched.
   */
  async mint(origin, credentials, resolver) {
    const client = await this.#bindings.client();
    this.#sweep();
    const request = { v: PRESENTATION_VERSION, origin, client, nonce: mintNonce(), credentials };
    const check = validatePresentationRequest(request, resolver);
    if (!check.ok) throw new Error(`presentation request invalid: ${check.reason}`);
    // The global store holds 128 requests and evicts the oldest.
    // In production, add a rate limit per client.
    if (this.#entries.size >= 128) this.#entries.delete(this.#entries.keys().next().value);
    this.#entries.set(request.nonce, { request, expiresAt: Date.now() + this.#ttlMs });
    return request;
  }

  /** Returns the stored request for `nonce` and forgets it; null if unknown/expired. */
  take(nonce) {
    if (typeof nonce !== "string") return null;
    const entry = this.#entries.get(nonce);
    if (!entry) return null;
    this.#entries.delete(nonce);
    return entry.expiresAt > Date.now() ? entry.request : null;
  }

  #sweep() {
    const now = Date.now();
    for (const [nonce, entry] of this.#entries) {
      if (entry.expiresAt <= now) this.#entries.delete(nonce);
    }
  }
}

/**
 * Issuer keys from the discovery document, cached. The document lists every
 * issuer's BBS public key with a validity window; rotation is overlapping
 * windows, so a refresh every few minutes is plenty. Fails closed: with no
 * document ever fetched, `keys()` throws and sign-in is refused.
 */
export class IssuerKeyCache {
  #issuer;
  #ttlMs;
  #document = null;
  #fetchedAt = 0;

  constructor(issuer, { ttlMs = 10 * 60 * 1000 } = {}) {
    this.#issuer = issuer;
    this.#ttlMs = ttlMs;
  }

  async keys() {
    if (!this.#document || Date.now() - this.#fetchedAt > this.#ttlMs) {
      try {
        this.#document = await fetchCredentialIssuerKeys({ issuer: this.#issuer });
        this.#fetchedAt = Date.now();
      } catch (err) {
        // Keep serving a previously fetched document through a transient
        // outage; keys rotate with overlapping windows, so it stays valid.
        if (!this.#document || Date.now() - this.#fetchedAt > 2 * this.#ttlMs) throw err;
      }
    }
    return this.#document.keys;
  }
}

/**
 * The published fact definitions, addressed and ready to ask with.
 *
 * Recompute the fact ID to detect a definition filed under the wrong ID.
 * Use pinned { factId, definition } pairs to restrict the accepted revisions
 * and avoid fetching the catalogue.
 */
export async function factSnapshotFrom(entries) {
  const facts = [];
  for (const entry of entries) {
    const addressed = await parseAndAddressFactDefinition(entry?.definition);
    if (!addressed.ok || addressed.factId !== entry.factId) continue;
    facts.push(addressed);
  }
  const built = await createVerifiedSchemaResolver(facts.map((f) => [f.factId, f.definition]));
  if (!built.ok) throw new Error(`fact definitions unusable: ${built.reason}`);
  const byId = new Map(facts.map((f) => [f.factId, f.definition]));
  return {
    resolver: built.resolver,
    /** The definition for a fact ID, or null. */
    definition: (factId) => byId.get(factId) ?? null,
    /**
     * A request entry for the fact named `name`, disclosing the values named
     * in `disclose` (definition names: `over_18`, `given_name`, …), or null
     * when no published definition carries that name.
     *
     * The accept-set is every revision of the fact (editing a
     * definition mints a new id) that keeps each requested value in the same
     * slot, so whichever revision the user holds, the result reads the same.
     */
    entry(name, disclose = [], { maxAgeDays } = {}) {
      const named = facts.filter((f) => f.definition.name === name);
      if (named.length === 0) return null;
      const slotsOf = (definition) =>
        disclose.map((value) => {
          const index = definition.values.findIndex((v) => v.name === value);
          return index < 0 ? null : valueSlotName(index);
        });
      const slots = slotsOf(named[0].definition);
      if (slots.includes(null)) return null;
      const accepted = named.filter((f) =>
        slotsOf(f.definition).every((slot, i) => slot === slots[i]),
      );
      return {
        facts: accepted.map((f) => f.factId),
        disclose: slots,
        ...(maxAgeDays === undefined ? {} : { maxAgeDays }),
      };
    },
  };
}

/**
 * `factSnapshotFrom` over a published definitions list
 * (`GET https://one.ultidem.com/api/credentials/facts`), cached like the issuer
 * keys. Definitions are immutable by construction, so a stale list only
 * lacks newly published facts; a refresh every few minutes is plenty.
 */
export class FactCatalog {
  #url;
  #ttlMs;
  #snapshot = null;
  #fetchedAt = 0;

  constructor(url, { ttlMs = 10 * 60 * 1000 } = {}) {
    this.#url = url;
    this.#ttlMs = ttlMs;
  }

  async snapshot() {
    if (!this.#snapshot || Date.now() - this.#fetchedAt > this.#ttlMs) {
      try {
        const response = await fetch(this.#url, { signal: AbortSignal.timeout(5000), headers: { accept: "application/json" } });
        if (!response.ok) throw new Error(`fact definitions: HTTP ${response.status}`);
        const chunks = [];
        let size = 0;
        for await (const chunk of response.body) {
          size += chunk.length;
          if (size > 1024 * 1024) throw new Error("fact catalogue too large");
          chunks.push(chunk);
        }
        const body = JSON.parse(Buffer.concat(chunks).toString());
        if (!Array.isArray(body?.facts)) throw new Error("fact definitions: malformed document");
        this.#snapshot = await factSnapshotFrom(body.facts);
        this.#fetchedAt = Date.now();
      } catch (err) {
        if (!this.#snapshot || Date.now() - this.#fetchedAt > 2 * this.#ttlMs) throw err;
      }
    }
    return this.#snapshot;
  }
}

/**
 * Verify one presentation against the request this server minted for it.
 * Returns `{ ok: true, sub, assurance, email, credentials, omitted }` or
 * `{ ok: false, reason }`. `reason` is the SDK's stable code; log it, but
 * show the user one generic failure.
 *
 * `credentials` carry each fact's definition `name` and `label`, and its
 * disclosed values keyed by the definition's value names (`over_18`,
 * `given_name`) rather than the wire's slot names (`v1`…).
 *
 * `omitted` lists requested accept-sets with NO proof in the presentation.
 * That is not a failure — declining is deliberately indistinguishable from
 * not holding — but an RP that depended on one of those credentials MUST
 * check this list (or `credentials`) before granting whatever depended on it.
 */
export async function verifyPresentation({ presentation, request, origin, issuerKeys, facts, now }) {
  // PresentationRequestStore.take deletes the nonce synchronously. Sidecar
  // callers do the same in their RP store before sending the stored request.
  const result = await verifySignInPresentationWithProvenance({
    nonceAlreadyConsumed: true,
    presentation,
    request,
    origin,
    issuerKeys,
    resolver: facts.resolver,
    // Unix seconds; omit for the system clock (tests and the sidecar pass it).
    ...(now === undefined ? {} : { now }),
  });
  if (!result.ok) return result;

  let assurance = null;
  const credentials = [];
  for (const credential of result.credentials) {
    if (credential.fact === IDENTITY_CREDENTIAL_TYPE) {
      // The one enumerated credential; its assurance bitfield is always disclosed.
      assurance = credential.disclosed.assurance ?? null;
      continue;
    }
    // Resolvable: verification above resolved every proven fact through it.
    const definition = facts.definition(credential.fact);
    const disclosed = {};
    for (const [slot, value] of Object.entries(credential.disclosed)) {
      disclosed[slotDisplayName(definition, slot) ?? slot] = value;
    }
    credentials.push({
      assuranceLevel: credential.assuranceLevel,
      fact: credential.fact,
      name: definition.name,
      label: definition.consent.label,
      disclosed,
      exp: credential.exp,
    });
  }
  const email = credentials.find((c) => c.name === "email")?.disclosed.email ?? null;
  return { ok: true, sub: result.sub, assurance, email, credentials, omitted: result.omitted };
}

/** The canonical origin of this app; the request's `origin` must equal it. */
export function appOriginOf(baseUrl) {
  const origin = canonicalOrigin(baseUrl);
  if (!origin) throw new Error(`APP_BASE_URL is not a canonical https/loopback origin: ${baseUrl}`);
  return origin;
}

// The RP already discovered the keys, or the sidecar operator pinned their
// location. Keep that source even when it is hosted separately from the IdP.
export class IdTokenVerifier {
  #verifier;

  constructor({ issuer, jwksUri, fetchImpl = fetch, ttlMs }) {
    this.#verifier = createIdTokenVerifier({
      issuer,
      ttlMs,
      jwksUri,
      fetch: fetchImpl,
    });
  }

  async verify(token, { audience, nonce, typ = "JWT", skipAudienceCheck = false, skipNonceCheck = false } = {}) {
    if (typeof token !== "string" || token.length > 32 * 1024) return { ok: false, reason: "TOKEN_MALFORMED" };
    if (audience === undefined && skipAudienceCheck !== true) return { ok: false, reason: "TOKEN_AUDIENCE_MISMATCH" };
    if (nonce === undefined && skipNonceCheck !== true) return { ok: false, reason: "TOKEN_NONCE_MISMATCH" };
    // /token permits the RP to check audience itself. Only in that mode,
    // select the token's own audience without asserting an RP identity.
    if (audience === undefined) {
      try {
        const { aud, azp } = JSON.parse(Buffer.from(token.split(".")[1], "base64url"));
        audience = azp ?? (Array.isArray(aud) ? aud[0] : aud);
      } catch {
        return { ok: false, reason: "TOKEN_MALFORMED" };
      }
    }
    const result = await this.#verifier.verify(token, {
      clientId: audience,
      ...(typ === "at+jwt" ? { tokenType: typ } : nonce === undefined ? { allowMissingNonce: true } : { nonce }),
    });
    if (!result.ok) return result;
    if (typ === "at+jwt" && nonce !== undefined && result.claims.nonce !== nonce) {
      return { ok: false, reason: "TOKEN_NONCE_MISMATCH" };
    }
    return result;
  }
}
