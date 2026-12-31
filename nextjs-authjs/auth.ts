/**
 * Auth.js (NextAuth v5) configured with Ultidem as a custom OIDC provider.
 *
 * Ultidem publishes a standard discovery document, so `type: "oidc"` +
 * `issuer` is all Auth.js needs — it resolves the endpoints and runs the
 * authorization-code flow with PKCE. Ultidem signs the ID token with
 * ML-DSA-87; the `signIn` callback below checks that signature with
 * @ultidem/sdk against the provider's JWKS before the session is made.
 */
import { APP_ORIGIN, CLIENT_ID, CLIENT_SECRET, ISSUER } from "@/lib/ultidem/config";
import NextAuth, { type Profile } from "next-auth";

import { verifyIdToken } from "@/lib/ultidem/id-token";

declare module "next-auth" {
  interface Session {
    ageSession?: string;
    /** Every claim Ultidem released for this sign-in. */
    claims?: Record<string, unknown>;
  }
}

/** `name` is optional — compose it from given/family when absent. */
export function displayName(claims: Record<string, unknown>): string {
  if (typeof claims.name === "string" && claims.name) return claims.name;
  const composed = [claims.given_name, claims.family_name]
    .filter((part): part is string => typeof part === "string" && part.length > 0)
    .join(" ");
  return composed || "(no name shared)";
}

function logUltidemSignIn(profile: Profile): void {
  const p = profile as Record<string, unknown>;
  console.log("================ Sign in with One ================");
  console.log(`sub          : ${p.sub}`);
  if (process.env.DEBUG_CLAIMS !== "1") return;
  console.log(`name         : ${displayName(p)}`);
  console.log(`given_name   : ${p.given_name ?? "(not shared)"}`);
  console.log(`family_name  : ${p.family_name ?? "(not shared)"}`);
  // An email claim is only ever released from a valid email-fact proof, so
  // its presence is the verification; there is no email_verified flag.
  console.log(`email        : ${p.email ?? "(not shared)"}`);
  console.log("--- full UserInfo claims ---");
  console.log(JSON.stringify(profile, null, 2));
  console.log("=================================================");
}

export const { handlers, auth, signIn, signOut } = NextAuth({
  useSecureCookies: APP_ORIGIN.startsWith("https:"),
  trustHost: true,
  // Auth.js errors can include the rejected provider response.
  logger: { error: () => console.error("Sign-in failed") },
  providers: [
    {
      id: "ultidem",
      name: "One",
      type: "oidc",
      // OIDC still validates the ID token and nonce, then fetches UserInfo.
      idToken: false,
      issuer: ISSUER,
      clientId: CLIENT_ID,
      clientSecret: CLIENT_SECRET,
      authorization: { params: { scope: "openid profile email" } },
      checks: ["pkce", "state", "nonce"],
    },
  ],
  callbacks: {
    async signIn({ profile, account }) {
      const checked = await verifyIdToken(account?.id_token ?? "", CLIENT_ID);
      return checked.ok && typeof profile?.sub === "string" && profile.sub.length > 0 && profile.sub === checked.claims.sub;
    },
    jwt({ token, profile }) {
      // Only the initial, approved sign-in carries a UserInfo profile.
      if (profile) {
        logUltidemSignIn(profile);
        token.ageSession = crypto.randomUUID();
        token.claims = profile as Record<string, unknown>;
      }
      return token;
    },
    session({ session, token }) {
      session.claims = token.claims as Record<string, unknown> | undefined;
      session.ageSession = token.ageSession as string;
      return session;
    },
  },
});
