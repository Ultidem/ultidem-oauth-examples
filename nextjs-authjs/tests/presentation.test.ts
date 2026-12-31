/**
 * Offline test of the direct sign-in server pieces: a fact catalogue shaped
 * like the published one, test-only issuers issue an identity, an email and
 * an age credential to a fake holder, the holder builds a presentation for a
 * request this server would mint (with its client binding), and the verifier
 * accepts it — and rejects a replayed nonce and a wrong origin, reports a
 * declined fact in `omitted`, and drops a fact definition that does not hash
 * to its ID. No network, no extension.
 */
import { beforeAll, describe, expect, it } from "vitest";
import {
  beginIssuance,
  buildPresentation,
  completeIssuance,
  establishPredicates,
  generateNymSecret,
  type HolderCredential,
} from "@ultidem/sdk/credentials/protocol";
import {
  computeFactId,
  monthNumber,
  type FactDefinition,
  type IssuerKeyRecord,
  type MessageValue,
} from "@ultidem/sdk/credentials";
// Test-only issuer: deliberately NOT on the credentials barrel — an RP imports
// the verifying half without the forging half riding along.
import {
  createTestClientBindingIssuer,
  createTestIssuer,
  type TestIssuer,
} from "@ultidem/sdk/credentials/issuer-testkit";
import {
  ClientBindingCache,
  factSnapshotFrom,
  mintPresentationRequest,
  signInCredentials,
  takePresentationRequest,
  verifyPresentation,
  type FactSnapshot,
} from "@/lib/ultidem/presentation";

const ORIGIN = "http://localhost:4002";
const ISSUER = "https://oauth.ultidem.com";
const now = Math.floor(Date.now() / 1000);

// Definitions shaped like the published ones (one.ultidem.com/api/credentials/facts).
const DEFINITIONS: Record<string, FactDefinition> = {
  email: {
    v: 1,
    name: "email",
    shape: "f1",
    values: [{ name: "email", encoding: "utf8", disclosure: "request", kind: "value" }],
    expGrid: "month-end-next",
    validityDays: 30,
    consent: {
      label: "Verified email address",
      description: "An email address you have proven you control.",
    },
  },
  age: {
    v: 1,
    name: "age",
    shape: "f4",
    values: ["over_13", "over_16", "over_18", "over_21"].map((name) => ({
      name,
      encoding: "u64" as const,
      disclosure: "request" as const,
      kind: "predicate" as const,
    })),
    expGrid: "year-end-plus-5",
    validityDays: 1825,
    consent: { label: "Age", description: "That you are older than a threshold." },
  },
};

const ids: Record<string, string> = {};
let facts: FactSnapshot;
let keys: IssuerKeyRecord[];
let credentials: HolderCredential[];
let s: bigint;
let bindingFetches = 0;
let bindings: ClientBindingCache;

beforeAll(async () => {
  const served = [];
  for (const [name, definition] of Object.entries(DEFINITIONS)) {
    ids[name] = await computeFactId(definition);
    served.push({ factId: ids[name], definition });
  }
  // A served entry whose document does not hash to its ID must be dropped.
  served.push({ factId: ids.age, definition: { ...DEFINITIONS.age, name: "age_forged" } });
  facts = await factSnapshotFrom(served);

  const window = { notBefore: now - 3600, notAfter: now + 30 * 86400 };
  const identityIssuer = await createTestIssuer({
    issuer: "ultidem-identity",
    kid: "test-identity",
    facts: ["identity:core"],
    seed: new Uint8Array(32).fill(1),
    resolver: facts.resolver,
    ...window,
  });
  const factIssuer = await createTestIssuer({
    issuer: "ultidem-facts",
    kid: "test-facts",
    facts: [ids.email, ids.age],
    definitions: { [ids.email]: DEFINITIONS.email, [ids.age]: DEFINITIONS.age },
    seed: new Uint8Array(32).fill(2),
    resolver: facts.resolver,
    ...window,
  });
  keys = [identityIssuer.record, factIssuer.record];

  s = generateNymSecret();
  const verifiedAt = monthNumber(now);
  const issued: [TestIssuer, string, Record<string, MessageValue>][] = [
    [identityIssuer, "identity:core", { sidc: "test-sidc", assurance: 1 }],
    [factIssuer, ids.email, { v1: "ada@example.com", verified_at: verifiedAt }],
    [
      factIssuer,
      ids.age,
      {
        ...establishPredicates(DEFINITIONS.age, ["over_13", "over_16", "over_18"]),
        verified_at: verifiedAt,
      },
    ],
  ];
  credentials = [];
  for (const [issuer, fact, established] of issued) {
    const pending = await beginIssuance({ s, fact });
    const response = await issuer.issue({ request: pending.request, established, iat: now });
    const done = await completeIssuance({
      s,
      pending,
      response,
      resolver: facts.resolver,
      issuerPublicKey: issuer.keyPair.publicKey,
    });
    if (!done.ok) throw new Error(`issuance failed: ${done.reason}`);
    credentials.push(done.credential);
  }

  // The IdP's client binding, served the way GET /api/oauth/client-binding
  // answers — checked for the client credentials, fetched once and cached.
  const idp = await createTestClientBindingIssuer(ISSUER);
  bindings = new ClientBindingCache({
    issuer: ISSUER,
    clientId: "cli_example",
    clientSecret: "s3cret",
    fetchImpl: async (url, init) => {
      bindingFetches += 1;
      const auth = new Headers(init?.headers).get("authorization");
      if (
        String(url) !== `${ISSUER}/api/oauth/client-binding` ||
        auth !== `Basic ${Buffer.from("cli_example:s3cret").toString("base64")}`
      ) {
        return new Response(null, { status: 401 });
      }
      // Two origins for one client: the proofs stay bound to the one asking.
      const binding = await idp.mint({
        clientId: "cli_example",
        origins: [ORIGIN, "https://other.example"],
        exp: now + 86400,
      });
      return Response.json({ binding, expiresAt: now + 86400 });
    },
  });
}, 120_000);

const mint = (entries = signInCredentials(facts)) =>
  mintPresentationRequest(ORIGIN, entries, facts.resolver, bindings);

describe("fact catalogue", () => {
  it("drops an entry that does not hash to its ID", () => {
    expect(facts.entry("age_forged", ["over_18"])).toBeNull();
  });

  it("names facts by their definition's name and value names", () => {
    expect(signInCredentials(facts)).toEqual([
      { facts: [ids.email], disclose: ["v1"], maxAgeDays: 365 },
    ]);
    expect(facts.entry("age", ["over_18"])).toEqual({ facts: [ids.age], disclose: ["v3"] });
    expect(facts.entry("age", ["over_99"])).toBeNull();
  });
});

describe("direct sign-in (presentation)", () => {
  it("accepts a presentation for a request this server minted", async () => {
    const request = await mint();
    expect(request.client).toMatchObject({ issuer: ISSUER, id: "cli_example" });
    const built = await buildPresentation({ origin: ORIGIN, clientBindingVerified: true, request, credentials, s, now, resolver: facts.resolver });
    if (!built.ok) throw new Error(`holder failed: ${built.reason}`);

    const stored = takePresentationRequest(request.nonce);
    expect(stored).not.toBeNull();
    const result = await verifyPresentation({
      presentation: JSON.stringify(built.presentation),
      request: stored!,
      origin: ORIGIN,
      keys,
      facts,
    });
    expect(result).toMatchObject({
      ok: true,
      sub: built.presentation.sub,
      assurance: 1,
      email: "ada@example.com",
      omitted: [],
    });
    if (result.ok) {
      expect(result.credentials[0]).toMatchObject({
        fact: ids.email,
        assuranceLevel: "none",
        name: "email",
        label: "Verified email address",
        disclosed: { email: "ada@example.com" },
      });
    }
  }, 60_000);

  it("reads a predicate by its value name", async () => {
    const request = await mint([facts.entry("age", ["over_18"])!]);
    const built = await buildPresentation({ origin: ORIGIN, clientBindingVerified: true, request, credentials, s, now, resolver: facts.resolver });
    if (!built.ok) throw new Error(`holder failed: ${built.reason}`);
    const result = await verifyPresentation({
      presentation: built.presentation,
      request: takePresentationRequest(request.nonce)!,
      origin: ORIGIN,
      keys,
      facts,
    });
    expect(result.ok && result.credentials[0]).toMatchObject({
      name: "age",
      disclosed: { over_18: 1 },
    });
  }, 60_000);

  it("consumes the nonce exactly once", async () => {
    const request = await mint();
    expect(takePresentationRequest(request.nonce)).not.toBeNull();
    expect(takePresentationRequest(request.nonce)).toBeNull();
  });

  it("rejects a presentation at another origin", async () => {
    const request = await mint();
    const built = await buildPresentation({ origin: ORIGIN, clientBindingVerified: true, request, credentials, s, now, resolver: facts.resolver });
    if (!built.ok) throw new Error(`holder failed: ${built.reason}`);
    takePresentationRequest(request.nonce);

    const elsewhere = { ...request, origin: "https://other.example" };
    const result = await verifyPresentation({
      presentation: built.presentation,
      request: elsewhere,
      origin: "https://other.example",
      keys,
      facts,
    });
    expect(result.ok).toBe(false);
  }, 60_000);

  it("reports a declined fact in omitted, sign-in still ok", async () => {
    const request = await mint();
    const built = await buildPresentation({
      origin: ORIGIN, clientBindingVerified: true,
      request,
      credentials,
      s,
      now,
      declined: [ids.email],
      resolver: facts.resolver,
    });
    if (!built.ok) throw new Error(`holder failed: ${built.reason}`);
    const stored = takePresentationRequest(request.nonce);
    const result = await verifyPresentation({
      presentation: built.presentation,
      request: stored!,
      origin: ORIGIN,
      keys,
      facts,
    });
    expect(result).toMatchObject({ ok: true, email: null, omitted: [[ids.email]] });
  }, 60_000);

  it("fetched the client binding once, then served it from cache", () => {
    expect(bindingFetches).toBe(1);
  });
});
