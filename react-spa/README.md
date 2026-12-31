# Sign in with One using React SPA (PKCE hook) + minimal token relay

A Vite + React app where the whole PKCE flow lives in one reusable hook,
[`src/useUltidemAuth.js`](src/useUltidemAuth.js). Copy it into your own app
and wire the two endpoints. Like the vanilla-JS example, a small Node relay
handles what a browser can't: the code-for-token exchange (Ultidem's token
endpoint is confidential-clients-only with no CORS, so the client secret must
stay server-side, the backend-for-frontend pattern), and the offline
verification of the direct extension sign-in.

This example demonstrates **both** ways to sign a user in:

1. **OAuth redirect** with standard `authorization_code` + PKCE, driven by the
   browser (`src/useUltidemAuth.js`).
2. **Direct browser-extension sign-in** uses local verification without a redirect.
   The relay creates a *presentation request* (`v: 2`: this origin,
   the app's client binding, a single-use nonce and the facts it wants to
   see). The One extension answers with
   an **anonymous-credential presentation** (zero-knowledge proofs over the
   credentials it holds, bound to this origin and that request). The
   relay verifies it **offline** with
   [`@ultidem/sdk`](https://github.com/Ultidem/ultidem-node-sdk)'s
   `verifySignInPresentationWithProvenance`.

Both paths yield the **same `sub`** for the same One ID: the pseudonym is a
function of the user's secret and your app's client (IdP issuer +
`client_id`), whichever flow carries it. Try the extension button on either the signed-out page or, once signed
in, the *"Same subject, no redirect"* section. The fresh proof confirms that the holder is present.

After sign-in, try **Age check** on the profile. The relay keeps the verified
subject and age result in a server session. The page only displays the result.

## Prerequisites

Register an OIDC app at <https://developer.ultidem.com> with:

- Redirect URI: `http://localhost:4013/callback`
- Scopes: `openid profile email`
- For the [profile age check](../ACCOUNT-VERIFICATION.md#age-check-on-your-profile),
  select `verified_claims.age_over_18` and **Accept low-assurance** for the
  optional estimate or physical driving licence.
- Grant types: `authorization_code`

**Also accept weaker checks: an age estimate or a physical driving licence** is off by default.
A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off.

## Run with Docker (recommended)

```bash
cp .env.example .env      # fill in ULTIDEM_CLIENT_ID / ULTIDEM_CLIENT_SECRET
docker compose up --build
```

## Run natively

Use Node.js 22.13 or later. `npm install` includes `@ultidem/sdk`.

```bash
cp .env.example .env   # set the client ID and secret before starting
npm install
npm run build
node --env-file=.env server.js
```

Open <http://localhost:4013> and click **Sign in with One**.

Only `sub` is logged by default. Enable `DEBUG_CLAIMS=1` only for local debugging with test data.

## Files

- [`src/useUltidemAuth.js`](src/useUltidemAuth.js) · the hook: PKCE
  generation, redirect, callback handling, session state. The part you copy.
- [`src/useExtensionSignIn.js`](src/useExtensionSignIn.js) · the direct
  browser-extension sign-in handshake (see below), as a React hook.
- [`src/App.jsx`](src/App.jsx) · sign-in button / claims display, the
  `ExtensionSignIn` component wired into both views.
- [`src/OneSignInButton.jsx`](src/OneSignInButton.jsx) · a drop-in
  **"Sign in with One"** button (see below).
- [`src/styles.css`](src/styles.css) · presentation only; nothing here is
  required to integrate Ultidem.
- [`server.js`](server.js) · static files + `POST /token` relay +
  `GET /config`, the direct sign-in endpoints (`POST /signin/request`,
  `POST /signin/verify`).
- [`ultidem-verify.js`](ultidem-verify.js) · the request store (single-use
  nonces), the client-binding cache, the fact catalogue, the issuer-key
  cache, and the `verifySignInPresentation` call
  (byte-identical to the copy in `node-express`, `spa-vanilla-pkce` and
  `tor-onion`).

Notes: profile fields are user-controlled and may be absent. `sub` is your
app's pseudonym for the user (keyed on the client, the same as the OAuth flow). See
[`../docs/CONCEPTS.md`](../docs/CONCEPTS.md).

## The sign-in button

[`src/OneSignInButton.jsx`](src/OneSignInButton.jsx) is the standard
**"Sign in with One"** button from
<https://developer.ultidem.com/docs/sign-in-button>, as a React component. Its
look is [`src/one-signin.css`](src/one-signin.css), a copy of the stylesheet
that page publishes: no script, font or image, and the ring is drawn in CSS.
Copy both files into your own app:

```jsx
import { OneSignInButton } from "./OneSignInButton.jsx";

<OneSignInButton onClick={login} />                      // light pill, 44px
<OneSignInButton onClick={login} theme="dark" />         // for dark pages
<OneSignInButton onClick={login} text="continue" />      // "Continue with One"
<OneSignInButton onClick={login} text="icon" />          // the ring alone
```

Keep the words, colours and ring as they are; the page above lists the
themes, shapes, sizes and what not to change.

### Checking for the extension

The **Sign in with the One extension** button stays available. On page
load and on each click, the [sign-in hook](src/useExtensionSignIn.js)
sends `ULTIDEM_EXTENSION_GET_INFO` via `window.postMessage`. If the
extension doesn't answer, the page offers installation and unlock help
and a [Get the One extension](https://one.ultidem.com/get) link.
It checks again when you return to the tab or press **Check again**.

The OAuth redirect path is never gated. It still needs a signer, but the
hand-off happens on Ultidem's own page, which accepts **either** the
extension in this browser **or** the One app on the user's phone, so
there is nothing for the RP to detect up front.

## How the direct extension sign-in works

```
browser (React)              relay (server.js)               extension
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

The relay's only network calls are cached fetches of the issuer keys from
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
  it for a day; the extension verifies it against the IdP's JWKS.
- **The request is the relay's, and so is the hash.** Every proof is bound to
  the origin, nonce, timestamp and digest of the exact request. The verifier recomputes the
  hash from the copy it stored, never from anything the page sends, so a
  presentation made for another request, another origin, or another moment
  fails with `INVALID_PROOF`. The nonce is consumed before verification; a
  replay finds no request.
- **The page never verifies anything.** It ferries the request to the
  extension and the presentation back; until the relay has checked the proofs
  under the issuer keys, the presentation is just bytes.
- **`email` is verified by construction.** The value arrives as a disclosed
  message of an `email` fact credential Ultidem's email issuer signed after
  the user proved the address; the proof is what carries it. There is no
  `email_verified` flag. The checkbox under the button toggles between asking
  for the email credential and an identity-only request, same `sub` either
  way, different disclosure.
- **`ok` is not "everything was proven".** A requested credential the user
  declined, or does not hold; indistinguishable by design, is simply
  absent, and the verifier lists its fact IDs in `omitted`. Sign-in still
  succeeds on the identity proof alone; anything that depended on a requested
  credential must check `omitted` (or `credentials`) before granting it.
- **Local dev only works where the extension runs.** The extension's content
  script injects on `*.ultidem.com`, on origins whose owner has proven
  control (DNS or onion key), and on `localhost` / `127.0.0.1` with local access enabled.
  In the One extension, turn on **Settings → Advanced → Allow localhost pages**,
  then reload `http://localhost:4013`. Turn the setting off when done.

## Account verification

Full concepts in
[`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md).

### Users who leave

There is no grant to poll: Ultidem keeps no per-user grant (the IdP holds
nothing but the pseudonymous `sub`), so it cannot tell you when a
user "disconnects". This SPA's session is its own. A user who leaves is
handled by your own account deletion and the data-rights endpoints; see
[`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md#when-a-user-leaves).

### Possession proof (step-up)

There is no separate "verify it's really me" endpoint: a fresh presentation
whose `sub` matches the signed-in one **is** the possession proof. Every
proof is freshly generated over a single-use nonce and this origin, so only
the holder of this pseudonym, present right now, can produce one. That is
exactly what the *"Same subject, no redirect"* section runs.
