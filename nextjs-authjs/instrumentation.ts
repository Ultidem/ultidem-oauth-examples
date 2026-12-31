/**
 * Next.js runs `register()` once when the server boots.
 *
 * The canonical-origin rule (see lib/ultidem/config.ts) has to fire HERE
 * rather than at the first request: a site whose APP origin is not one Ultidem
 * will mint a pseudonym for is misconfigured, and every sign-in on it would
 * fail with an opaque proof error. Evaluating the config module at start makes
 * that a refusal to boot instead.
 */
export async function register(): Promise<void> {
  // The edge runtime gets its own register() call; the config module is
  // server-only, so only validate it on Node.
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { validateConfig } = await import("./instrumentation.node");
    await validateConfig();
  }
}
