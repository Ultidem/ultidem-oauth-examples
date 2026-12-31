/**
 * The canonical-origin rule, enforced when lib/ultidem/config.ts is first
 * evaluated — which instrumentation.ts does at server start.
 *
 * Every proof is bound to this origin. An insecure origin (HTTP outside
 * loopback and .onion) must stop the server booting, not surface as an opaque
 * proof failure at a user's first sign-in.
 */
import { afterEach, describe, expect, it, vi } from "vitest";

async function loadOrigin(env: Record<string, string | undefined>): Promise<string> {
  vi.resetModules();
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) vi.stubEnv(key, "");
    else vi.stubEnv(key, value);
  }
  const mod = await import("@/lib/ultidem/config");
  return mod.APP_ORIGIN;
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
});

describe("APP_ORIGIN", () => {
  it("accepts https", async () => {
    await expect(loadOrigin({ ULTIDEM_APP_ORIGIN: "https://app.example.com" })).resolves.toBe(
      "https://app.example.com",
    );
  });

  it("accepts http on loopback and on .onion", async () => {
    await expect(loadOrigin({ ULTIDEM_APP_ORIGIN: "http://localhost:4002" })).resolves.toBe(
      "http://localhost:4002",
    );
    await expect(
      loadOrigin({ ULTIDEM_APP_ORIGIN: "http://abcdefghij234567.onion" }),
    ).resolves.toBe("http://abcdefghij234567.onion");
  });

  it("refuses plain http anywhere else", async () => {
    await expect(loadOrigin({ ULTIDEM_APP_ORIGIN: "http://app.example.com" })).rejects.toThrow(
      /http is accepted only for loopback and \.onion/,
    );
  });

  it("refuses a value that is not an origin at all", async () => {
    await expect(loadOrigin({ ULTIDEM_APP_ORIGIN: "not a url" })).rejects.toThrow(
      /ULTIDEM_APP_ORIGIN/,
    );
  });

  it("does not take ULTIDEM_APP_ORIGIN verbatim", async () => {
    // Uppercase host, a path and a default port: an origin string built by
    // hand rarely matches the browser’s window.location.origin exactly.
    await expect(
      loadOrigin({ ULTIDEM_APP_ORIGIN: "https://APP.Example.com:443/signin" }),
    ).resolves.toBe("https://app.example.com");
  });

  it("falls back to AUTH_URL, canonicalised, and validates that too", async () => {
    await expect(
      loadOrigin({ ULTIDEM_APP_ORIGIN: undefined, AUTH_URL: "https://app.example.com/api/auth" }),
    ).resolves.toBe("https://app.example.com");
    await expect(
      loadOrigin({ ULTIDEM_APP_ORIGIN: undefined, AUTH_URL: "http://app.example.com" }),
    ).rejects.toThrow(/AUTH_URL/);
  });
});
