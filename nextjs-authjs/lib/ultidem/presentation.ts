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
 * Proof checks run locally. The server fetches and caches issuer keys,
 * fact definitions and the client binding. State
 * lives on `globalThis` so it survives Next.js dev HMR module reloads.
 *
 * This is a TypeScript port of node-express/ultidem-verify.js, the reference
 * example; keep the two in step.
 */
import { randomBytes } from "node:crypto";
import {
  IDENTITY_CREDENTIAL_TYPE,
  PRESENTATION_VERSION,
  createVerifiedSchemaResolver,
  decodeClientBinding,
  fetchClientBinding,
  fetchCredentialIssuerKeys,
  parseAndAddressFactDefinition,
  slotDisplayName,
  validatePresentationRequest,
  valueSlotName,
  verifySignInPresentationWithProvenance,
  type CredentialSchemaId,
  type FactDefinition,
  type FactId,
  type IssuerKeyRecord,
  type MessageValue,
  type VerifiedFact,
  type PresentationRequest,
  type PresentationRequestClient,
  type PresentationRequestCredential,
  type SchemaResolver,
} from "@ultidem/sdk/credentials";
import { CLIENT_ID, CLIENT_SECRET, FACTS_URL, ISSUER } from "./config";

/**
 * Request-body ceiling for POST /signin/verify, in bytes: the wire
 * contract's 64 KB presentation ceiling plus envelope slack. An oversized
 * body is rejected before any cryptography.
 */
export const PRESENTATION_BODY_LIMIT_BYTES = 80 * 1024;

/**
 * Read a request body, stopping at the first byte past `limit` and returning
 * `null` then.
 *
 * The ceiling has to be enforced on the bytes actually READ. `Content-Length`
 * is attacker-authored and a chunked body has none, so trusting the header
 * bounds nothing; and `await request.text()` has already spent the memory the
 * ceiling exists to protect by the time you could measure it. Reading the
 * stream and abandoning it at the ceiling is the `io.LimitReader` contract the
 * Go example uses, expressed over the Web Streams body Next.js hands a route
 * handler.
 */
export async function readLimitedBody(
  request: Request | Response,
  limit: number = PRESENTATION_BODY_LIMIT_BYTES,
): Promise<string | null> {
  const stream = request.body;
  if (!stream) return "";
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        // Stop reading: the rest of the body is never pulled off the socket.
        await reader.cancel().catch(() => undefined);
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * What the direct sign-in asks for beyond the (implicit) identity credential.
 * `identity:core` is always proven and never listed. Ask for less and the
 * consent prompt is shorter; ask with `disclose: []` and you learn only that
 * a verified email exists, not which. `maxAgeDays` additionally discloses the
 * month the address was verified and bounds its age.
 *
 * Facts are named by their published definition's `name` and value names;
 * `facts.entry(...)` turns that into the wire form (fact IDs + slot names).
 * A fact the catalogue does not publish is simply not asked for.
 */
export function signInCredentials(facts: FactSnapshot): PresentationRequestCredential[] {
  return [facts.entry("email", ["email"], { maxAgeDays: 365 })].filter(
    (entry): entry is PresentationRequestCredential => entry !== null,
  );
}

/** A ≥128-bit, printable-ASCII, single-use nonce (43 chars base64url). */
export function mintNonce(): string {
  return randomBytes(32).toString("base64url");
}

// ---------------------------------------------------------------------------
// Fact definitions
// ---------------------------------------------------------------------------

/** One served catalogue entry, as `GET /api/credentials/facts` lists it. */
export interface FactCatalogueEntry {
  factId: string;
  definition: unknown;
}

/** The published fact definitions, addressed and ready to ask with. */
export interface FactSnapshot {
  /** Answers for every fact below (and `identity:core`). */
  resolver: SchemaResolver;
  /** The definition for a fact ID, or null. */
  definition(factId: FactId): FactDefinition | null;
  /**
   * A request entry for the fact named `name`, disclosing the values named in
   * `disclose` (definition names: `over_18`, `given_name`, …), or null when no
   * published definition carries that name and those values.
   */
  entry(
    name: string,
    disclose?: readonly string[],
    options?: { maxAgeDays?: number },
  ): PresentationRequestCredential | null;
}

/**
 * Recompute the fact ID to detect a definition filed under the wrong ID.
 * Use pinned { factId, definition } pairs to restrict the accepted revisions
 * and avoid fetching the catalogue.
 */
export async function factSnapshotFrom(
  entries: readonly FactCatalogueEntry[],
): Promise<FactSnapshot> {
  const facts: { factId: FactId; definition: FactDefinition }[] = [];
  for (const entry of entries) {
    const addressed = await parseAndAddressFactDefinition(entry?.definition);
    if (!addressed.ok || addressed.factId !== entry.factId) continue;
    facts.push({ factId: addressed.factId, definition: addressed.definition });
  }
  const built = await createVerifiedSchemaResolver(facts.map((f) => [f.factId, f.definition] as const));
  if (!built.ok) throw new Error(`fact definitions unusable: ${built.reason}`);
  const byId = new Map(facts.map((f) => [f.factId, f.definition]));
  return {
    resolver: built.resolver,
    definition: (factId) => byId.get(factId) ?? null,
    // The accept-set is every revision of the fact (editing a
    // definition mints a new id) that keeps each requested value in the same
    // slot, so whichever revision the user holds, the result reads the same.
    entry(name, disclose = [], { maxAgeDays } = {}) {
      const named = facts.filter((f) => f.definition.name === name);
      if (named.length === 0) return null;
      const slotsOf = (definition: FactDefinition): (string | null)[] =>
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
        disclose: slots as string[],
        ...(maxAgeDays === undefined ? {} : { maxAgeDays }),
      };
    },
  };
}

const TTL_MS = 5 * 60 * 1000;
const KEY_TTL_MS = 10 * 60 * 1000;

interface StoreEntry {
  request: PresentationRequest;
  expiresAt: number;
}

const globalState = globalThis as unknown as {
  __ultidemPresentationRequests?: Map<string, StoreEntry>;
  __ultidemIssuerKeys?: { keys: readonly IssuerKeyRecord[]; fetchedAt: number };
  __ultidemFacts?: { snapshot: FactSnapshot; fetchedAt: number };
  __ultidemClientBindings?: ClientBindingCache;
};

/**
 * `factSnapshotFrom` over the published definitions list
 * (`ULTIDEM_FACTS_URL`, default `https://one.ultidem.com/api/credentials/facts`),
 * cached like the issuer keys. Definitions are immutable by construction, so
 * a stale list only lacks newly published facts. Fails closed: with no list
 * ever fetched, this throws and sign-in is refused.
 */
export async function factSnapshot(): Promise<FactSnapshot> {
  const cached = globalState.__ultidemFacts;
  if (!cached || Date.now() - cached.fetchedAt > KEY_TTL_MS) {
    try {
      const response = await fetch(FACTS_URL, { cache: "no-store", signal: AbortSignal.timeout(5000), headers: { accept: "application/json" } });
      if (!response.ok) throw new Error(`fact definitions: HTTP ${response.status}`);
      const raw = await readLimitedBody(response, 1024 * 1024);
      if (!raw) throw new Error("Invalid or oversized fact catalogue");
      const body = JSON.parse(raw) as { facts?: unknown };
      if (!Array.isArray(body?.facts)) throw new Error("fact definitions: malformed document");
      const snapshot = await factSnapshotFrom(body.facts as FactCatalogueEntry[]);
      globalState.__ultidemFacts = { snapshot, fetchedAt: Date.now() };
    } catch (err) {
      if (!cached || Date.now() - cached.fetchedAt > 2 * KEY_TTL_MS) throw err;
    }
  }
  return (globalState.__ultidemFacts ?? cached!).snapshot;
}

// ---------------------------------------------------------------------------
// Client binding
// ---------------------------------------------------------------------------

/**
 * This app's client binding (see the header), fetched from
 * `{issuer}/api/oauth/client-binding` with the client credentials and cached
 * until an hour before it expires. A refresh that fails keeps serving the
 * cached binding while it is still valid.
 */
export class ClientBindingCache {
  readonly #issuer: string;
  readonly #clientId: string;
  readonly #clientSecret: string;
  readonly #fetch: typeof fetch | undefined;
  #cached: { client: PresentationRequestClient; expiresAt: number } | null = null;
  #pending: Promise<PresentationRequestClient> | null = null;

  constructor(input: {
    issuer: string;
    clientId: string;
    clientSecret: string;
    fetchImpl?: typeof fetch;
  }) {
    this.#issuer = input.issuer.replace(/\/+$/u, "");
    this.#clientId = input.clientId;
    this.#clientSecret = input.clientSecret;
    this.#fetch = input.fetchImpl;
  }

  /** The request's `client` member: `{ issuer, id, binding }`. */
  async client(): Promise<PresentationRequestClient> {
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

  async #load(): Promise<PresentationRequestClient> {
    const { binding, expiresAt } = await fetchClientBinding({
      issuer: this.#issuer,
      clientId: this.#clientId,
      clientSecret: this.#clientSecret,
      ...(this.#fetch ? { fetchImpl: this.#fetch } : {}),
    });
    const iss = decodeClientBinding(binding)?.payload.iss;
    if (iss !== this.#issuer) {
      throw new Error(
        `client binding names issuer ${iss}, expected ${this.#issuer} — check ULTIDEM_ISSUER_URI`,
      );
    }
    const client = { issuer: iss, id: this.#clientId, binding };
    this.#cached = { client, expiresAt };
    return client;
  }
}

/** The binding cache for this app's configured client. */
export function clientBindings(): ClientBindingCache {
  return (globalState.__ultidemClientBindings ??= new ClientBindingCache({
    issuer: ISSUER,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
  }));
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

const requests: Map<string, StoreEntry> = (globalState.__ultidemPresentationRequests ??=
  new Map());

/**
 * Build and remember a request for `origin`, keyed by its single-use nonce.
 * One entry per sign-in attempt; taken (deleted) exactly once at verification
 * so a presentation can never be replayed here. `credentials` is the list of
 * entries to ask for (build them with `FactSnapshot.entry`); `resolver`
 * answers for every fact named. Throws if the request does not validate — a
 * bug in the caller, never user input — or if the client binding cannot be
 * fetched. In-process only; a multi-instance deployment would back this with
 * Redis.
 */
export async function mintPresentationRequest(
  origin: string,
  credentials: PresentationRequestCredential[],
  resolver: SchemaResolver,
  bindings: ClientBindingCache = clientBindings(),
): Promise<PresentationRequest> {
  const client = await bindings.client();
  const now = Date.now();
  for (const [nonce, entry] of requests) {
    if (entry.expiresAt <= now) requests.delete(nonce);
  }
  const request = { v: PRESENTATION_VERSION, origin, client, nonce: mintNonce(), credentials };
  const check = validatePresentationRequest(request, resolver);
  if (!check.ok) throw new Error(`presentation request invalid: ${check.reason}`);
  // The global store holds 128 requests and evicts the oldest.
  // In production, add a rate limit per client.
  if (requests.size >= 128) requests.delete(requests.keys().next().value!);
  requests.set(request.nonce, { request: check.request, expiresAt: now + TTL_MS });
  return check.request;
}

/** Returns the stored request for `nonce` and forgets it; null if unknown/expired. */
export function takePresentationRequest(nonce: unknown): PresentationRequest | null {
  if (typeof nonce !== "string") return null;
  const entry = requests.get(nonce);
  if (!entry) return null;
  requests.delete(nonce);
  return entry.expiresAt > Date.now() ? entry.request : null;
}

/**
 * Issuer keys from the discovery document, cached. The document lists every
 * issuer's BBS public key with a validity window; rotation is overlapping
 * windows, so a refresh every few minutes is plenty. Fails closed: with no
 * document ever fetched, this throws and sign-in is refused. A previously
 * fetched document keeps serving through a transient outage.
 */
export async function issuerKeys(): Promise<readonly IssuerKeyRecord[]> {
  const cached = globalState.__ultidemIssuerKeys;
  if (!cached || Date.now() - cached.fetchedAt > KEY_TTL_MS) {
    try {
      const document = await fetchCredentialIssuerKeys({ issuer: ISSUER });
      globalState.__ultidemIssuerKeys = { keys: document.keys, fetchedAt: Date.now() };
    } catch (err) {
      if (!cached || Date.now() - cached.fetchedAt > 2 * KEY_TTL_MS) throw err;
    }
  }
  return (globalState.__ultidemIssuerKeys ?? cached!).keys;
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/** A proven fact, labelled from its definition. */
export interface ProvenFact {
  assuranceLevel: VerifiedFact["assuranceLevel"];
  /** The fact ID (the definition's digest). */
  fact: FactId;
  /** The definition's `name` (`email`, `age`, `document_identity`, …). */
  name: string;
  /** The definition's consent label. */
  label: string;
  /** Disclosed values keyed by the definition's value names, not slot names. */
  disclosed: Record<string, MessageValue>;
  exp: number;
}

export type VerifiedSignIn = {
  ok: true;
  sub: string;
  /** The identity credential's assurance bitfield (always disclosed). */
  assurance: number | null;
  email: string | null;
  credentials: ProvenFact[];
  /** Requested entries with no proof, each as its accept-set of fact IDs. */
  omitted: CredentialSchemaId[][];
};

export type PresentationVerdict = VerifiedSignIn | { ok: false; reason: string };

/**
 * Verify one presentation against the request this server minted for it.
 * `reason` is the SDK's stable code; log it, but show the user one generic
 * failure.
 *
 * `omitted` lists requested accept-sets with NO proof in the presentation.
 * That is not a failure — declining is deliberately indistinguishable from
 * not holding — but an RP that depended on one of those credentials MUST
 * check this list (or `credentials`) before granting whatever depended on it.
 */
export async function verifyPresentation(input: {
  presentation: unknown;
  request: PresentationRequest;
  origin: string;
  keys: readonly IssuerKeyRecord[];
  facts: FactSnapshot;
  now?: number;
}): Promise<PresentationVerdict> {
  const result = await verifySignInPresentationWithProvenance({
    nonceAlreadyConsumed: true, // The route took the stored request with takePresentationRequest.
    presentation: input.presentation,
    request: input.request,
    origin: input.origin,
    issuerKeys: input.keys,
    resolver: input.facts.resolver,
    ...(input.now === undefined ? {} : { now: input.now }),
  });
  if (!result.ok) return result;

  let assurance: number | null = null;
  const credentials: ProvenFact[] = [];
  for (const credential of result.credentials) {
    if (credential.fact === IDENTITY_CREDENTIAL_TYPE) {
      // The one enumerated credential; its assurance bitfield is always disclosed.
      const value = credential.disclosed.assurance;
      assurance = typeof value === "number" ? value : null;
      continue;
    }
    // Resolvable: verification above resolved every proven fact through it.
    const definition = input.facts.definition(credential.fact);
    if (!definition) continue;
    const disclosed: Record<string, MessageValue> = {};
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
  const email = credentials.find((c) => c.name === "email")?.disclosed.email;
  return {
    ok: true,
    sub: result.sub,
    assurance,
    email: typeof email === "string" ? email : null,
    credentials,
    omitted: result.omitted,
  };
}

export function acceptsJson(request: Request): boolean {
  return request.headers.get("content-type")?.split(";")[0].trim().toLowerCase() === "application/json";
}
