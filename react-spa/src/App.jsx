import { useState } from "react";
import { displayName, useUltidemAuth } from "./useUltidemAuth.js";
import { useExtensionSignIn } from "./useExtensionSignIn.js";
import { OneSignInButton, OneWordmark } from "./OneSignInButton.jsx";
import "./styles.css";

const GET_EXTENSION_URL = "https://one.ultidem.com/get";

function Masthead({ subtitle }) {
  return (
    <header className="masthead">
      <OneWordmark className="masthead__mark" height={26} />
      <div>
        <p className="masthead__title">React example</p>
        <p className="masthead__subtitle">{subtitle}</p>
      </div>
    </header>
  );
}

function GetExtension({ children, onRecheck }) {
  return (
    <div className="callout stack">
      <p className="muted">{children}</p>
      <a className="btn" href={GET_EXTENSION_URL} target="_blank" rel="noreferrer noopener">
        Get the One extension
      </a>
      <p className="muted">
        Already installed?{" "}
        <button type="button" className="linklike" onClick={onRecheck}>
          Check again
        </button>{" "}
        — this also re-checks by itself when you come back to this tab.
      </p>
    </div>
  );
}

// Shown while a flow is in flight; `status` is already user-facing prose.
function Status({ text }) {
  if (!text) return null;
  return (
    <p className="status" role="status">
      <span className="status__spinner" aria-hidden="true" />
      {text}
    </p>
  );
}

// Account verification (../ACCOUNT-VERIFICATION.md): there is no grant to
// poll — the possession proof below is the whole check.
function AccountVerification() {
  return (
    <section className="card stack">
      <h2>Account verification</h2>
      <p className="muted">
        Ultidem keeps no per-user grant this app could poll, so it cannot tell
        you when a user stops using your app: this page&apos;s session is its
        own. A user who leaves is handled by your own account deletion and the
        data-rights endpoints you register for your app.
      </p>
      <p className="muted">
        There is no separate &quot;verify it&apos;s really me&quot; endpoint:
        a fresh presentation whose <code>sub</code> matches the signed-in one{" "}
        <em>is</em> the possession proof — every proof in it is freshly
        generated over a single-use nonce, so it can only have been made by
        the holder of this pseudonym, right now. That is what the{" "}
        <em>&quot;Prove it&apos;s the same subject&quot;</em> button below
        demonstrates.
      </p>
    </section>
  );
}

// What the presentation actually disclosed — and what it deliberately didn't.
function PresentationDisclosure({ result }) {
  const requested = result.requested ?? [];
  const omitted = result.omitted ?? [];
  return (
    <div className="stack">
      <p className="muted">
        Each app gets a different pseudonym. Sign-in itself does not link your
        accounts, but sharing the same email address can.
      </p>
      {result.email ? (
        <p className="field">
          <span className="field__key">email</span>
          <span>
            <code>{result.email}</code>{" "}
            <span className="badge badge--ok">verified by credential</span>
          </span>
        </p>
      ) : requested.includes("email") ? (
        <p className="muted">
          Email was requested but not shared — declined, or no verified email
          held; the two are indistinguishable by design. Sign-in still
          succeeded on the identity proof alone. An app that <em>depended</em>{" "}
          on the email must check <code>omitted</code> before granting
          whatever needed it.
        </p>
      ) : (
        <p className="muted">
          Identity-only sign-in: no credential beyond <code>identity:core</code>{" "}
          was requested, so nothing but the pseudonym was disclosed. Tick the
          box and sign in again to compare.
        </p>
      )}
      {omitted.length > 0 ? (
        <p className="field">
          <span className="field__key">omitted</span>
          <span>{omitted.length} requested credential(s) not proven</span>
        </p>
      ) : null}
    </div>
  );
}

// Renders the "Sign in with the One extension" button plus its live
// status/result — used both on the signed-out view (no OAuth sub yet) and
// the signed-in view (passing the OAuth sub so the same-sub verdict shows).
function ExtensionSignIn({ oauthSub }) {
  const { signIn, status, result, error, busy, presence, recheck } = useExtensionSignIn();
  // Identity-only vs. identity + the email credential. Both return the same
  // `sub`; only the disclosure differs, which is the thing worth seeing side
  // by side.
  const [withEmail, setWithEmail] = useState(true);
  const matches = oauthSub && result ? oauthSub === result.sub : null;

  return (
    <div className="stack">
      <button
        type="button"
        className="btn"
        onClick={() => signIn({ identityOnly: !withEmail })}
        disabled={busy}
      >
        Sign in with the One extension
      </button>
      <label className="switch">
        <input
          type="checkbox"
          checked={withEmail}
          disabled={busy}
          onChange={(event) => setWithEmail(event.target.checked)}
        />
        <span>
          Also request the <code>email</code> fact (one consent
          row; discloses the verified address). Unchecked asks for nothing
          beyond <code>identity:core</code> — the presentation then
          carries the pseudonym and nothing else.
        </span>
      </label>
      <Status text={status || (presence === "probing" ? "Checking for the One extension…" : "")} />
      {!busy && presence === "absent" && (
        <GetExtension onRecheck={recheck}>
          {oauthSub
            ? "This check needs the One browser extension, and it did not answer in this browser. Your sign-in is not affected."
            : "This button needs the One browser extension, and it did not answer in this browser. Install or unlock it and try again, or use the main Sign in with One button, which also works with the One app on your phone."}
          {(window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1") &&
            " On localhost, first turn on Settings, Advanced, Allow localhost pages in the extension, then reload this page."}
        </GetExtension>
      )}
      {error ? (
        <div className="callout callout--err">
          <p className="callout__title">
            <strong>Sign-in failed</strong>
          </p>
          <p>{error}</p>
        </div>
      ) : null}
      {result ? (
        <div className="stack">
          <div className={`callout ${matches === false ? "callout--err" : "callout--ok"}`}>
            <p className="callout__title">
              <strong>Signed in with One in this browser</strong>
            </p>
            <p className="field">
              <span className="field__key">sub</span>
              <code>{result.sub}</code>
            </p>
            {matches === null ? (
              <p>
                Sign in to this app with the same One ID using OAuth.
                The ID token should contain the same sub.
              </p>
            ) : matches ? (
              <p>
                Same sub as your OAuth sign-in — both flows resolve to one
                client-keyed pseudonym, and the fresh proof shows its holder is
                present right now.
              </p>
            ) : (
              <p>
                Does not match your OAuth sub (<code>{oauthSub}</code>). This
                can happen if the extension holds a different One ID than the
                one used for the OAuth sign-in (e.g. a second, never-linked
                device).
              </p>
            )}
          </div>
          <PresentationDisclosure result={result} />
          <h3>Verified credentials (type, disclosed values, expiry)</h3>
          <pre>{JSON.stringify(result.credentials, null, 2)}</pre>
        </div>
      ) : null}
    </div>
  );
}

export default function App() {
  const { session, error, logout, issuerOrigin } = useUltidemAuth();

  if (error) {
    return (
      <main className="page">
        <Masthead subtitle="React SPA · authorization code + PKCE" />
        <section className="card stack">
          <h1>Sign-in failed</h1>
          <pre>{error}</pre>
        </section>
      </main>
    );
  }

  if (!session) {
    return (
      <main className="page">
        <Masthead subtitle="React SPA · authorization code + PKCE" />
        <section className="card stack">
          <h1>Sign in</h1>
          <p className="lede">
            A React single-page app signing in against{" "}
            <code>oauth.ultidem.com</code> with authorization code + PKCE. The
            code is swapped for tokens by a tiny same-origin relay, so the
            client secret never reaches the browser.
          </p>
          {/* A link to /login (useUltidemAuth starts the sign-in there), so
              that the button's Inline mode can open the sign-in in a frame
              on this page. one-signin-inline.js adds the switch here. */}
          <div data-one-signin="" {...(issuerOrigin ? { issuer: issuerOrigin } : {})}>
            <OneSignInButton href="/login" handoff={false} />
          </div>
          <p className="muted">
            Redirects to One and back to <code>/callback</code>. No password,
            no session at the provider.
          </p>
          <p className="divider-label">or</p>
          <p className="muted">
            Sign in directly through the browser extension — no redirect at
            all. The relay mints a presentation request, the extension answers
            with an anonymous-credential presentation, and the relay verifies
            it offline with <code>@ultidem/sdk</code>. Both paths resolve to
            the same pseudonym <code>sub</code> for this app.
          </p>
          <ExtensionSignIn oauthSub={null} />
        </section>
      </main>
    );
  }

  const { idClaims, userinfo } = session;
  return (
    <main className="page">
      <Masthead subtitle="React SPA · authorization code + PKCE" />

      <section className="card stack">
        <div className="card__header">
          <h1>Signed in</h1>
          <button type="button" className="btn" onClick={logout}>
            Log out
          </button>
        </div>
        <div className="identity">
          <span className="identity__name">{displayName(userinfo)}</span>
          {/* An email claim is only ever released from a valid email-fact
              proof, so its presence is the verification; there is no
              email_verified flag. See ../ACCOUNT-VERIFICATION.md. */}
          {userinfo.email ? (
            <>
              <span className="identity__email">{userinfo.email}</span>
              <span className="badge badge--ok">verified by credential</span>
            </>
          ) : null}
        </div>
        <div className="section stack">
          <h2>ID token claims</h2>
          <pre>{JSON.stringify(idClaims, null, 2)}</pre>
        </div>

        <div className="section stack">
          <h2>Userinfo</h2>
          <pre>{JSON.stringify(userinfo, null, 2)}</pre>
        </div>
      </section>

      <one-age />
      <AccountVerification />

      <section className="card stack">
        <h2>Same subject, no redirect</h2>
        <p className="muted">
          Sign in again, this time via the extension — no redirect — and
          confirm it resolves to the same <code>sub</code> as the OAuth
          sign-in above. A fresh presentation is also a live possession proof:
          only the holder of this pseudonym can produce one.
        </p>
        <ExtensionSignIn oauthSub={idClaims.sub} />
      </section>
    </main>
  );
}
