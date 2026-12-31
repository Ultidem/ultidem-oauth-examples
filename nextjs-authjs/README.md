# Sign in with One using Next.js + Auth.js (NextAuth v5)

This Next.js 16 App Router app uses [Auth.js](https://authjs.dev) with Ultidem
as a **custom OIDC provider**. Auth.js reads the standard discovery document. The page displays the returned claims.

This example demonstrates **both** ways to sign a user in:

1. **OAuth redirect** with standard `authorization_code` + PKCE via Auth.js's
   `signIn("ultidem")`.
2. **Direct browser-extension sign-in** uses local verification without a redirect.
   This server creates a *presentation request* (a single-use
   nonce, this app's client binding and the facts it wants to see). The
   One extension answers
   with an **anonymous-credential presentation** (zero-knowledge proofs over
   the credentials it holds, bound to this origin and that request). This
   server verifies it **offline** with
   [`@ultidem/sdk`](https://github.com/Ultidem/ultidem-node-sdk)'s
   `verifySignInPresentation`.

   Your app receives a pseudonym (`sub`) and the values the person shares.
   Each app gets a different pseudonym, so sign-in itself does not link
   accounts. Sharing an email address can still link them.

Both paths yield the **same `sub`** for the same One ID: the pseudonym is a
function of the user's secret and your app's OAuth client, whichever flow
carries it.
The home page demonstrates this live: after an OAuth sign-in, click *"Prove
it's the same subject"* to run the extension flow and see the matching `sub`.
The fresh proof also confirms that the holder is present.

## Prerequisites

Register an OIDC app at <https://developer.ultidem.com> with:

- Sign-in redirect URI: `http://localhost:4002/api/auth/callback/ultidem`
- Age check redirect URI: `http://localhost:4002/api/auth/callback/age`
  (Auth.js callback paths are always `/api/auth/callback/<provider-id>`)
- Scopes: `openid profile email`
- For the [profile age check](../ACCOUNT-VERIFICATION.md#age-check-on-your-profile),
  select `verified_claims.age_over_18` and **Accept low-assurance** for the
  optional estimate or physical driving licence.
- Grant types: `authorization_code`

**Also accept weaker checks: an age estimate or a physical driving licence** is off by default.
A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off.

## Configure `.env`

For either run option, copy `.env.example` to `.env` and fill in the client ID and secret.
Generate a fresh `AUTH_SECRET` with `openssl rand -hex 32` and put it in `.env` before starting.

## Run with Docker (recommended)

```bash
docker compose up --build
```

## Run natively

Use Node.js 22.x from 22.13 onward, 24.x or 26+. `npm install` includes `@ultidem/sdk`.

```bash
npm install
npm run dev            # Next.js loads .env automatically
```

Open <http://localhost:4002> and click **Sign in with One**.

Only `sub` is logged by default. Enable `DEBUG_CLAIMS=1` only for local debugging with test data.

## Where the integration lives

- [`auth.ts`](auth.ts) · the entire provider config
  (`type: "oidc"`, `idToken: false`, PKCE, state and nonce). Auth.js checks
  the ID token's issuer, audience, expiry and nonce before fetching UserInfo.
  The `signIn` callback verifies the ML-DSA-87 signature and requires a non-empty
  UserInfo subject matching the signed token. Only then does the `jwt` callback
  log the subject and save UserInfo in the session.
- [`app/api/auth/[...nextauth]/route.ts`](app/api/auth/%5B...nextauth%5D/route.ts)
  mounts the Auth.js handlers
- [`app/page.tsx`](app/page.tsx) · server component: sign-in button or the
  claims table, using `auth()` / `signIn()` / `signOut()` server actions
- [`app/signin/request/route.ts`](app/signin/request/route.ts),
  [`app/signin/verify/route.ts`](app/signin/verify/route.ts) and
  [`lib/ultidem/presentation.ts`](lib/ultidem/presentation.ts), the direct
  sign-in path: mints and stores the presentation request (single-use nonce,
  client binding), caches the issuer keys from the discovery document and
  the published fact definitions (each rehashed to its ID), and runs
  `verifySignInPresentation` offline. A TypeScript port of
  [`../node-express/ultidem-verify.js`](../node-express/ultidem-verify.js),
  the reference example
- [`public/extension-signin.js`](public/extension-signin.js) · the browser
  side of the direct path: the `window.postMessage` handshake with the
  extension (`ULTIDEM_CREDENTIAL_PRESENT` → `ULTIDEM_CREDENTIAL_PRESENTED`,
  wire format from `@ultidem/sdk`)
- [`lib/ultidem/config.ts`](lib/ultidem/config.ts) · the canonical origin.
  `ULTIDEM_APP_ORIGIN` (or `APP_BASE_URL`, then Auth.js’s `AUTH_URL`) goes through
  the SDK's `canonicalOrigin` and an invalid origin stops startup
- [`instrumentation.ts`](instrumentation.ts) loads [the Node startup checks](instrumentation.node.ts)
  to reject invalid origins and missing or placeholder secrets at startup.
- [`proxy.ts`](proxy.ts) rejects JSON posts to the home page, where sign-out expects a form.
- [`tests/presentation.test.ts`](tests/presentation.test.ts),
  [`tests/config.test.ts`](tests/config.test.ts) and
  [`tests/body-limit.test.ts`](tests/body-limit.test.ts), `npm test`: an
  offline test over a local fact catalogue: test-only issuers issue
  credentials, a holder builds a presentation for a request carrying a
  client binding, and the verifier accepts it (email and an age predicate by
  value name), rejects replays and other origins, reports a declined fact in
  `omitted`, and drops a definition that does not hash to its ID; plus the
  canonical-origin rule and the body ceiling

### The two rules this example enforces itself

**Canonical origin, at startup.** Every proof is bound to this site's origin
and the client binding must list it, so a misconfigured
origin is a total, silent sign-in failure. `https`, or `http` only for
loopback (`localhost`, `127.0.0.1`, `[::1]`) and `*.onion`:

```bash
npm run build
ULTIDEM_APP_ORIGIN=http://app.example.com npx next start -p 4002   # must FAIL
```

`instrumentation.ts` runs at server bootstrap; the config module throws there
and the process exits non-zero with the rule on stderr. CI asserts both the
exit and the message.

**Presentation-body ceiling, on the bytes actually read.** `POST
/signin/verify` reads the request stream through `readLimitedBody` and
abandons it at the ceiling. `Content-Length` is attacker-authored and a
chunked body has none, and `await request.text()` would already have spent
the memory the ceiling exists to protect by the time you could measure it.

## How the direct extension sign-in works

```
page                         this backend                    extension
 |  POST /signin/request         |                               |
 |------------------------------>|  mint { v, origin, client,    |
 |          { request }          |   nonce, credentials }, keep  |
 |                               |   a copy                      |
 |<------------------------------|                               |
 |                                                               |
 |  postMessage ULTIDEM_CREDENTIAL_PRESENT { request }           |
 |-------------------------------------------------------------->|
 |            ← user sees one consent row per credential →       |  proofs over
 |                                                               |  identity:core
 |  ULTIDEM_CREDENTIAL_PRESENTED { presentation }                |  + email fact,
 |<--------------------------------------------------------------|  bound to
 |                                                               |  origin+nonce
 |  POST /signin/verify { nonce, presentation }                  |  +request hash
 |------------------------------>|  take(nonce) → our request    |
 |                               |  verifySignInPresentation(    |
 |                               |    presentation, request,     |
 |                               |    origin, issuerKeys,        |
 |                               |    resolver)                  |
 |   { sub, email, credentials } |    offline                    |
 |<------------------------------|                               |
```

The server's only network calls are cached fetches of the issuer keys from
`{issuer}/.well-known/ultidem-credential-issuers`, of the fact definitions
from `https://one.ultidem.com/api/credentials/facts` (`ULTIDEM_FACTS_URL`), and of
its client binding from `{issuer}/api/oauth/client-binding`.

Things worth knowing:

- **The `sub` matches the OAuth flow** because both are the same pseudonym:
  `Nym = H2C(client context)^(s + 1)`, computed by the holder from its secret `s`
  and your app's client (IdP issuer + `client_id`). The OAuth IdP is just
  another verifier of the same presentation. Your redirect URIs may span
  several origins: every one of them sees the same `sub`.
- **Every request carries a client binding.** A page could name any
  `client_id`, so the extension only computes the pseudonym for a client the
  IdP vouches for on the page's origin: a JWS listing your registered
  redirect-URI origins. `ClientBindingCache` fetches it from
  `{issuer}/api/oauth/client-binding` with your client credentials and keeps
  it for a day; the extension verifies it against the IdP's JWKS. If it
  cannot be fetched, `POST /signin/request` answers 503
  `client_binding_unavailable`.
- **The request is the server's, and so is the hash.** Every proof is bound
  to the origin, nonce, timestamp and digest of the exact request. The verifier recomputes
  the hash from the copy it stored, never from anything the page sends, so a
  presentation made for another request, another origin, or another moment
  fails with `INVALID_PROOF`. The nonce is consumed before verification; a
  replay finds no request.
- **Facts are named by content hash.** On the wire a request names a fact by
  the content hash of its published definition document and a value by its
  slot (`v1`…), e.g. `{ "facts": ["2c9693f0…"], "disclose": ["v3"] }` for
  `over_18`. `facts.entry("age", ["over_18"])` builds that from human names,
  and `verifyPresentation` maps the disclosed slots back to value names
  (`credentials[i].name`, `.disclosed.over_18`). The catalogue checks each definition against
  its ID. Pin trusted `{ factId, definition }` pairs with `factSnapshotFrom`
  when you need to control exactly which revisions the app accepts.
- **`email` is verified by construction.** The value arrives as a disclosed
  message of an `email` credential the Ultidem email issuer signed after
  the user proved the address; the proof is what carries it. There is no
  `email_verified` flag to check. Passing `maxAgeDays` also discloses the
  month of verification and rejects anything older. A disclosed email *is* a
  correlator between the sites it is disclosed to. The scheme protects the
  binding, not the value; the consent prompt says so.
- **`ok` is not "everything was proven".** A requested credential the user
  declined or does not hold is
  simply absent, and the verifier reports its accept-set (the fact IDs it
  would have taken) in `omitted`. Sign-in
  still succeeds on the identity proof alone, but anything that depended on a
  requested credential must check `omitted` (or `credentials`) before
  granting it.
- **Keep the credential engine unbundled.** It uses `import.meta.resolve`
  to load files from `@digitalbazaar/bbs-signatures` at runtime.
  [Next.js configuration](next.config.ts) keeps that package and
  `@ultidem/sdk` in `serverExternalPackages` so Node can resolve them.
- **Local dev only works where the extension runs.** The extension's content
  script injects on `*.ultidem.com`, on origins whose owner has proven control
  (DNS or onion key), and on `localhost` / `127.0.0.1` with local access enabled.
  In the One extension, turn on **Settings → Advanced → Allow localhost pages**,
  then reload `http://localhost:4002`. Turn the setting off when done.

## Users who leave, and step-up

There is no grant to poll: Ultidem keeps no per-user grant (the IdP holds
nothing but the pseudonymous `sub`), so it cannot tell you when a
user "disconnects". This app's session is its own. To check the user is still
present, ask for a fresh presentation and require the same `sub`. A user who
leaves is handled by your own account deletion and the data-rights endpoints.
See [`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md#when-a-user-leaves).
