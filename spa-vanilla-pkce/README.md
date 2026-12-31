# Sign in with One using vanilla browser JS (PKCE) + minimal token relay

The smallest possible browser integration: no OAuth library, no framework.
[`public/app.js`](public/app.js) does the whole authorization-code + PKCE
flow with Web Crypto and `fetch`, and a tiny Node relay
([`server.js`](server.js), `node:http`) does the one thing a browser can't:
the code-for-token exchange that needs the client secret.

The page displays the returned claims.

This example demonstrates **both** ways to sign a user in:

1. **OAuth redirect** with standard `authorization_code` + PKCE, driven by the
   browser.
2. **Direct browser-extension sign-in** uses local verification without a redirect.
   The relay creates a *presentation request* (`v: 2`: this origin, the app's
   client binding, a single-use nonce and the facts it wants to see). The
   One extension answers with an
   **anonymous-credential presentation** (zero-knowledge proofs over the
   credentials it holds, bound to this origin and that request). The
   relay verifies it **offline** with
   [`@ultidem/sdk`](https://github.com/Ultidem/ultidem-node-sdk)'s
   `verifySignInPresentationWithProvenance`.

   Your app receives a pseudonym (`sub`) and the values the person shares.
   Each app gets a different pseudonym, so sign-in itself does not link
   accounts. Sharing an email address can still link them.

Both paths yield the **same `sub`** for the same One ID: the pseudonym is a
function of the user's secret and your app's client (IdP issuer +
`client_id`), whichever flow carries it. After an OAuth sign-in, click *"Prove it's the same subject"* to run the
extension flow and see the matching `sub`.
The fresh proof also confirms that the holder is present.

## Why is there a `server.js` at all?

Ultidem's token endpoint only issues tokens to **confidential clients**
(`client_secret_basic` / `client_secret_post`) and sends no CORS headers, so
a browser can't complete the exchange alone, and the secret must never ship
in page JS. The relay:

- `GET /config` · hands the browser the authorization endpoint + client ID
- `POST /token` · takes `{ code, code_verifier, redirect_uri, nonce }` and
  exchanges the code using the client secret. The relay verifies the ID token
  against its configured client ID and the nonce from the authorization
  request, then fetches userinfo and returns `{ id_token, userinfo }`.

This is the "backend-for-frontend" pattern OAuth 2.1 recommends for SPAs
anyway. The direct sign-in needs a backend too: the request must be minted
and stored by something the page can't tamper with, and the proofs are
verified with `@ultidem/sdk`, the one dependency this example has.

After sign-in, try **Age check** on the profile. The relay keeps the verified
subject and age result in a server session. The page only displays the result.

## Prerequisites

Register an OIDC app at <https://developer.ultidem.com> with:

- Redirect URI: `http://localhost:4006/callback`
- Scopes: `openid profile email`
- For the [profile age check](../ACCOUNT-VERIFICATION.md#age-check-on-your-profile),
  select `verified_claims.age_over_18` and **Accept low-assurance** for the
  optional estimate or physical driving licence.
- Grant types: `authorization_code`

**Also accept weaker checks: an age estimate or a physical driving licence** is off by default.
A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off.

## Run with Docker (recommended)

```bash
cp .env.example .env   # fill in ULTIDEM_CLIENT_ID / ULTIDEM_CLIENT_SECRET
docker compose up --build
```

## Run natively

Use Node.js 22.13 or later. `npm install` includes `@ultidem/sdk`.

```bash
cp .env.example .env   # set the client ID and secret before starting
npm install            # pulls @ultidem/sdk
node --env-file=.env server.js
```

Open <http://localhost:4006>, click **Sign in with One**, and check both
consoles (browser devtools + terminal) for the subject log.

Only `sub` is logged by default. Enable `DEBUG_CLAIMS=1` only for local debugging with test data.

## Files

- [`public/app.js`](public/app.js) · PKCE + state, the redirect, the
  callback handling, claim display. All browser-side protocol logic.
- [`server.js`](server.js) · static files + `POST /token` relay
  (code + verifier in, `{ id_token, userinfo }` out) + `GET /config`, plus
  the direct extension path: `POST /signin/request` and
  `POST /signin/verify`.
- [`ultidem-verify.js`](ultidem-verify.js) · the request store (single-use
  nonces), the issuer-key cache, and the `verifySignInPresentation` call
  (byte-identical to the copy in `node-express`, `react-spa` and
  `tor-onion`).
- [`public/extension-signin.js`](public/extension-signin.js) · the browser
  side of the direct path: the `window.postMessage` handshake with the
  extension (`ULTIDEM_CREDENTIAL_PRESENT` → `ULTIDEM_CREDENTIAL_PRESENTED`,
  wire format from `@ultidem/sdk`).

## How the direct extension sign-in works

```
page                         relay (server.js)              extension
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
- **The request is the relay's, and so is the hash.** Every proof is bound
  to the origin, nonce, timestamp and digest of the exact request. The verifier recomputes
  the hash from the copy the relay stored, never from anything the page
  sends, so a presentation made for another request, another origin, or
  another moment fails with `INVALID_PROOF`. The nonce is consumed before
  verification; a replay finds no request.
- **Ask only for what you need.** `signInCredentials` in `server.js` asks
  for the `email` fact with `facts.entry("email", ["email"], { maxAgeDays:
  365 })`. `disclose: []` proves a verified email exists without learning
  it; an empty list asks for nothing beyond identity. Facts are named on the
  wire by the content hash of their published definition and values by slot
  (`{ "facts": ["2c9693f0…"], "disclose": ["v3"] }`); `facts.entry("age",
  ["over_18"])` or `facts.entry("citizen_us", ["citizen"])` builds that from
  names, from the rehashed catalogue. A predicate can only be disclosed as true;
  declined, not held and not established are indistinguishable.
- **`email` is verified by construction.** The value arrives as a disclosed
  message of an `email` fact credential the Ultidem email issuer signed after
  the user proved the address; the proof is what carries it. There is no
  `email_verified` flag to check. Passing `maxAgeDays` also discloses the
  month of verification and rejects anything older. A disclosed email *is* a
  correlator between the sites it is disclosed to. The scheme protects the
  binding, not the value; the consent prompt says so.
- **`ok` is not "everything was proven".** A requested credential the user
  declined or does not hold is
  simply absent, and the verifier lists its fact IDs in `omitted`. Sign-in
  still succeeds on the identity proof alone, but anything that depended on
  a requested credential must check `omitted` (or `credentials`) before
  granting it.
- **Local dev only works where the extension runs.** The extension's content
  script injects on `*.ultidem.com`, on origins whose owner has proven control
  (DNS or onion key), and on `localhost` / `127.0.0.1` with local access enabled.
  In the One extension, turn on **Settings → Advanced → Allow localhost pages**,
  then reload `http://localhost:4006`. Turn the setting off when done.

## Users who leave, and step-up

There is no grant to poll: Ultidem keeps no per-user grant (the IdP holds
nothing but the pseudonymous `sub`), so it cannot tell you when a
user "disconnects". This app's session is its own. To check the user is still
present, ask for a fresh presentation and require the same `sub`. A user who
leaves is handled by your own account deletion and the data-rights endpoints.
See [`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md#when-a-user-leaves).

## Security notes

- The relay forwards the browser's `redirect_uri`.
  Ultidem validates it against the registration.
- `state` protects against CSRF; the PKCE verifier lives in
  `sessionStorage`, scoped to the tab.
- `sub` is pairwise (unique to your app). Profile fields are user-controlled
  and may be absent. See [`../docs/CONCEPTS.md`](../docs/CONCEPTS.md).
