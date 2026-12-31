/**
 * Shared Ultidem configuration for the direct sign-in endpoints.
 *
 * The issuer + client credentials are the same ones auth.ts uses.
 * `APP_ORIGIN` MUST byte-match the page's `window.location.origin`: every
 * proof in a presentation is bound to it, the client binding must list it
 * (one of this client's redirect-URI origins), and the extension refuses a
 * request for any other origin.
 *
 * That makes a misconfigured origin a silent, total sign-in failure, so it is
 * resolved through the SDK's `canonicalOrigin` and validated HERE, when this
 * module is first evaluated — `instrumentation.ts` evaluates it at server
 * start, so the app refuses to boot rather than failing at its users' first
 * sign-in. https, or http ONLY for loopback (localhost, 127.0.0.1, [::1]) and
 * *.onion: Ultidem mints no pseudonym for http://app.example.com.
 */
import { canonicalOrigin } from "@ultidem/sdk/credentials";

function resolveOrigin(): string {
  const source = ["ULTIDEM_APP_ORIGIN", "APP_BASE_URL", "AUTH_URL"].find(key => process.env[key]);
  const configured = (source && process.env[source]) || "http://localhost:4002";
  // Never taken verbatim: canonicalOrigin lowercases the host, drops any path
  // and credentials, and returns null for anything that is not an origin the
  // IdP would mint a pseudonym for.
  const origin = canonicalOrigin(configured);
  if (!origin) {
    throw new Error(
      `${source} must be https; http is accepted only for loopback and .onion: ${configured}`,
    );
  }
  return origin;
}

export const ISSUER = process.env.ULTIDEM_ISSUER_URI ?? "https://oauth.ultidem.com";
export const CLIENT_ID = process.env.ULTIDEM_CLIENT_ID ?? "";
export const CLIENT_SECRET = process.env.ULTIDEM_CLIENT_SECRET ?? "";
/**
 * The published fact definitions (email, age, citizenship, document name) the
 * direct sign-in asks for. Each is rehashed to its ID on load.
 */
export const FACTS_URL =
  process.env.ULTIDEM_FACTS_URL ?? "https://one.ultidem.com/api/credentials/facts";

/** This app's canonical site origin — every proof is bound to it. */
export const APP_ORIGIN = resolveOrigin();
