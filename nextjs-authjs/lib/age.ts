import NextAuth from "next-auth";
import { auth } from "@/auth";
import { APP_ORIGIN, CLIENT_ID, CLIENT_SECRET, ISSUER } from "./ultidem/config";
import { verifyIdToken } from "./ultidem/id-token";
import { ageToken } from "@/age-check";

type Pending = { state: string; allowLowAge: boolean; expires: number };
type AgeSession = { sub: string; pending?: Pending; ageNonce?: string };

// Route bundles share a bounded in-memory store keyed by the signed-in session.
const shared = globalThis as typeof globalThis & { ageSessions?: Map<string, AgeSession> };
const sessions = shared.ageSessions ??= new Map<string, AgeSession>();

export async function ageSession() {
  const login = await auth();
  const id = login?.ageSession;
  const sub = login?.claims?.sub;
  if (!id || typeof sub !== "string" || !sub) return;
  if (!sessions.has(id)) {
    if (sessions.size >= 1024) sessions.delete(sessions.keys().next().value!);
    sessions.set(id, { sub });
  }
  return sessions.get(id);
}

// A separate callback and separate OAuth cookies keep the two purposes apart.
// Returning a URL from signIn ends the flow before Auth.js creates a session.
export function ageAuth(session: AgeSession, pending?: Pending) {
  const secure = APP_ORIGIN.startsWith("https:");
  const cookie = (name: string) => ({
    name: "age." + name, options: { httpOnly: true, sameSite: "lax" as const, path: "/", secure, maxAge: 300 },
  });
  return NextAuth({
    trustHost: true, useSecureCookies: secure,
    cookies: { state: cookie("state"), nonce: cookie("nonce"), pkceCodeVerifier: cookie("pkce") },
    logger: { error: () => console.error("Age approval unavailable") },
    providers: [{
      id: "age", name: "One", type: "oidc", issuer: ISSUER,
      clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, checks: ["pkce", "state", "nonce"],
    }],
    callbacks: {
      async signIn({ account }) {
        if (!pending) return false;
        const checked = await verifyIdToken(account?.id_token ?? "", CLIENT_ID);
        if (!checked.ok) return false;
        ageToken(session, session.sub, checked.claims, pending.allowLowAge);
        return "/";
      },
    },
  });
}
