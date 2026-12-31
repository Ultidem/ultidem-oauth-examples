import { createElement } from "react";
import Script from "next/script";
import { auth, displayName, signOut } from "@/auth";
import { ISSUER_ORIGIN } from "@/lib/sign-in";

export const dynamic = "force-dynamic";

export default async function Home() {
  const session = await auth();

  if (!session) {
    return (
      <main>
        <h1>One + Next.js (Auth.js)</h1>
        {/* A link to GET /login (lib/sign-in.ts), so that the button's Inline
            mode can open the sign-in in a frame on this page. */}
        <p data-one-signin="" {...{ issuer: ISSUER_ORIGIN }}>
          <a className="one-signin" href="/login">
            <span className="one-signin__mark" aria-hidden="true" />
            Sign in with One
          </a>
        </p>
        <hr />
        <h2>Or: sign in directly with the browser extension</h2>
        <p>
          No redirect. This server mints a presentation request with a
          single-use nonce; the One extension answers with an
          anonymous-credential presentation — zero-knowledge proofs over the
          credentials it holds, bound to this origin and that request — and
          this server verifies it offline with <code>@ultidem/sdk</code>. The{" "}
          <code>sub</code> is the user&apos;s pseudonym for this app — the
          same one the OAuth flow yields, and other apps receive different pseudonyms.
        </p>
        <button id="ext-signin">Sign in with the One extension</button>
        <p id="ext-status" role="status" aria-live="polite"></p>
        <div id="ext-result" aria-live="polite"></div>
        <Script src="/extension-signin.js" strategy="afterInteractive" />
        <Script src="/one-signin-inline.js" strategy="afterInteractive" />
      </main>
    );
  }

  const claims = session.claims ?? {};
  const sub = claims.sub as string | undefined;
  return (
    <main>
      <h1>Signed in</h1>
      <p>
        <strong>{displayName(claims)}</strong>{" "}
        {/* An email claim is only ever released from a valid email-fact
            proof, so its presence is the verification; there is no
            email_verified flag. See ../ACCOUNT-VERIFICATION.md. */}
        {claims.email ? (
          <>
            &lt;{claims.email as string}&gt;{" "}
            <span style={{ color: "green" }}>(verified by credential)</span>
          </>
        ) : null}
      </p>
      <h2>Claims One returned</h2>
      <pre>{JSON.stringify(claims, null, 2)}</pre>
      <hr />
      {createElement("one-age")}
      <Script src="/age.js" strategy="afterInteractive" />
      <h2>Same subject, no redirect</h2>
      <p>
        Your OAuth <code>sub</code> is <code>{sub}</code>. Sign in again with
        the browser extension directly — a fresh presentation, verified
        offline by this server, bound to this request — and watch the same <code>sub</code> come back. A match is also
        a live possession proof: the holder of this pseudonym is present right
        now (the step-up / recovery primitive).
      </p>
      <button id="ext-signin" data-oauth-sub={sub}>
        Prove it&apos;s the same subject
      </button>
      <p id="ext-status" role="status" aria-live="polite"></p>
      <div id="ext-result" aria-live="polite"></div>
      <Script src="/extension-signin.js" strategy="afterInteractive" />
      <hr />
      <form
        action={async () => {
          "use server";
          await signOut();
        }}
      >
        <button type="submit">Log out</button>
      </form>
    </main>
  );
}
