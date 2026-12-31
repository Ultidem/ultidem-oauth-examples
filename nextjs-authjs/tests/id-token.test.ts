/**
 * The ID-token check auth.ts runs on every sign-in: ML-DSA-87 against the
 * JWKS, and nothing else.
 */
import { generateKeyPairSync, sign } from "node:crypto";

import { generateJwsKeyPair, jwsPublicJwk, signJws } from "@ultidem/sdk/suite";
import { describe, expect, it, vi } from "vitest";

const ISSUER = "https://oauth.test";
const key = generateJwsKeyPair();
const jwks = { keys: [jwsPublicJwk(key.publicKey)] };
const b64 = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString("base64url");
const now = Math.floor(Date.now() / 1000);
const claims = { iss: ISSUER, sub: "nym_a", aud: "cli", iat: now, exp: now + 600 };
const mint = (header: Record<string, unknown>, payload: Record<string, unknown>, secret = key.secretKey): string => {
  const input = `${b64(header)}.${b64(payload)}`;
  return `${input}.${signJws(secret, input)}`;
};
const header = { alg: "ML-DSA-87", typ: "JWT", kid: key.kid };
const fetchKeys = vi.fn(async (url: string) =>
  Response.json(String(url) === ISSUER + "/jwks" ? jwks : { issuer: ISSUER, jwks_uri: ISSUER + "/jwks" }),
);
vi.stubEnv("ULTIDEM_ISSUER_URI", ISSUER);
vi.stubGlobal("fetch", fetchKeys);
const { verifyIdToken } = await import("@/lib/ultidem/id-token");
const check = (token: string) => verifyIdToken(token, "cli");

describe("verifyIdToken", () => {
  it("rejects a token issued beyond the allowed clock skew", async () => {
    expect(await check(mint(header, { ...claims, iat: now + 300 }))).toEqual({ ok: false, reason: "TOKEN_NOT_YET_VALID" });
  });
  it("accepts an ML-DSA-87 token signed by a key in the JWKS", async () => {
    const token = mint(header, claims);
    expect(await check(token)).toMatchObject({ ok: true, claims: { sub: "nym_a" } });
    fetchKeys.mockClear();
    expect(await check(token)).toMatchObject({ ok: true });
    expect(fetchKeys).not.toHaveBeenCalled();
  });

  it("refuses ES256, even under a kid the JWKS lists", async () => {
    const p256 = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const input = `${b64({ alg: "ES256", typ: "JWT", kid: key.kid })}.${b64(claims)}`;
    const sig = sign("sha256", Buffer.from(input), { key: p256.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
    expect(await check(`${input}.${sig}`)).toEqual({ ok: false, reason: "TOKEN_ALG_UNSUPPORTED" });
  });

  it("refuses another key's signature, another audience, another issuer, and an expired token", async () => {
    expect(await check(mint(header, claims, generateJwsKeyPair().secretKey))).toEqual({ ok: false, reason: "TOKEN_SIGNATURE_INVALID" });
    expect(await check(mint(header, { ...claims, aud: "other" }))).toEqual({ ok: false, reason: "TOKEN_AUDIENCE_MISMATCH" });
    expect(await check(mint(header, { ...claims, iss: "https://evil.test" }))).toEqual({ ok: false, reason: "TOKEN_ISSUER_MISMATCH" });
    expect(await check(mint(header, { ...claims, exp: now - 3600 }))).toEqual({ ok: false, reason: "TOKEN_EXPIRED" });
    expect(await check(mint({ ...header, kid: "nope" }, claims))).toEqual({ ok: false, reason: "TOKEN_KEY_UNKNOWN" });
  });
});
