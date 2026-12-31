import { generateJwsKeyPair, jwsPublicJwk, signJws } from "@ultidem/sdk/suite";
import { expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const issuer = "https://oauth.test";
const origin = "https://app.test";
const cookies = new Map<string, string>();
vi.mock("next/headers", () => ({
  headers: () => new Headers({ host: "app.test", "x-forwarded-proto": "https" }),
  cookies: () => ({ set: (name: string, value: string) => cookies.set(name, value) }),
}));
vi.mock("@/auth", () => ({ auth: () => ({ ageSession: "session", claims: { sub: "signed-in" } }) }));

it("the age callback finishes before Auth.js creates a new login", async () => {
  vi.stubEnv("ULTIDEM_ISSUER_URI", issuer);
  vi.stubEnv("ULTIDEM_CLIENT_ID", "cli");
  vi.stubEnv("ULTIDEM_CLIENT_SECRET", "secret");
  vi.stubEnv("AUTH_URL", origin);
  vi.stubEnv("APP_BASE_URL", origin);
  vi.stubEnv("AUTH_SECRET", "a random secret for tests only");
  const key = generateJwsKeyPair();
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
  let nonce: string | null;
  vi.stubGlobal("fetch", async (url: string) => {
    switch (String(url)) {
      case issuer + "/.well-known/openid-configuration":
        return Response.json({ issuer, authorization_endpoint: issuer + "/authorize", token_endpoint: issuer + "/token",
          userinfo_endpoint: issuer + "/userinfo", jwks_uri: issuer + "/jwks", code_challenge_methods_supported: ["S256"], id_token_signing_alg_values_supported: ["ML-DSA-87"] });
      case issuer + "/jwks":
        return Response.json({ keys: [jwsPublicJwk(key.publicKey)] });
      case issuer + "/token": {
        const now = Math.floor(Date.now() / 1000);
        const claims = { iss: issuer, nonce, sub: "signed-in", aud: "cli", iat: now, exp: now + 300,
          verified_claims: { verification: { assurance_level: "low" }, claims: { age_over_18: true } } };
        const input = encode({ alg: "ML-DSA-87", typ: "JWT", kid: key.kid }) + "." + encode(claims);
        return Response.json({ token_type: "Bearer", access_token: "unused", id_token: input + "." + signJws(key.secretKey, input) });
      }
      default: throw new Error("Unexpected request");
    }
  });
  const age = await import("@/app/age/[[...action]]/route");
  const callback = await import("@/app/api/auth/callback/age/route");
  const start = await age.GET(new NextRequest(origin + "/age?allowLowAge=1"));
  const params = new URL(start.headers.get("location")!).searchParams;
  expect(params.get("scope")).toBe("openid");
  expect(params.get("redirect_uri")).toBe(origin + "/api/auth/callback/age");
  nonce = params.get("nonce");
  const back = new URL(params.get("redirect_uri")!);
  back.searchParams.set("state", params.get("state")!);
  back.searchParams.set("code", "test");
  const cookie = [...cookies].map(pair => pair.join("=")).join("; ");
  const response = await callback.GET(new NextRequest(back, { headers: { cookie } }));
  expect(response.headers.get("location")).toBe(origin + "/");
  expect(response.headers.get("set-cookie") ?? "").not.toContain("session-token");
  const result = await age.GET(new NextRequest(origin + "/age/result"));
  expect(await result.json()).toMatchObject({ proof: { level: "low" } });
});
