/**
 * The ID token's signature, checked with @ultidem/sdk.
 *
 * Ultidem signs id_tokens with ML-DSA-87 (`alg: "ML-DSA-87"`, keys published
 * as `kty: "AKP"` JWKs) and nothing classical beside it. Auth.js
 * checks the claims of a token it received straight from the token endpoint
 * over TLS but does not verify an ML-DSA signature; `auth.ts` calls
 * `verifyIdToken` on every sign-in, so a session never rests on a token whose
 * signature was not checked. Any other `alg` is refused.
 */
import { createIdTokenVerifier } from "@ultidem/sdk/oidc";
import { ISSUER } from "./config";

const verifier = createIdTokenVerifier({ issuer: ISSUER });

// Auth.js checks the authorization nonce before the signIn callback.
export function verifyIdToken(token: string, audience: string) {
  return verifier.verify(token, {
    clientId: audience,
    allowMissingNonce: true,
  });
}
