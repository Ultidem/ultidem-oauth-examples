# Sign in with One using PHP (plain, no framework)

A handful of small PHP files using
[`league/oauth2-client`](https://oauth2-client.thephpleague.com/) (flow +
built-in PKCE), with the ML-DSA-87 ID token checked against the JWKS by the
[verifier sidecar](../verifier-sidecar), no framework required.
The page displays the returned claims.

> Why the sidecar for the ID token? Ultidem signs it with ML-DSA-87
> and nothing classical beside it, and no PHP JOSE library
> verifies ML-DSA yet.

This example demonstrates **both** ways to sign a user in:

1. **OAuth redirect** with standard `authorization_code` + PKCE via
   `league/oauth2-client`.
2. **Direct browser-extension sign-in** uses local verification without a redirect.
   This server creates a *presentation request* (a single-use
   nonce, this app's client binding, and the facts it wants to see). The
   One extension answers with an
   **anonymous-credential presentation** (zero-knowledge proofs over the
   credentials it holds, bound to this origin and that request). The
   [`../verifier-sidecar`](../verifier-sidecar) process verifies it
   **offline** with [`@ultidem/sdk`](https://github.com/Ultidem/ultidem-node-sdk)'s
   `verifySignInPresentation`.

   Your app receives a pseudonym (`sub`) and the values the person shares.
   Each app gets a different pseudonym, so sign-in itself does not link
   accounts. Sharing an email address can still link them.

Both paths yield the **same `sub`** for the same One ID: the pseudonym is a
function of the user's secret and your client (IdP issuer + `client_id`), whichever flow carries
it. The home page demonstrates this live: after an OAuth sign-in, click
*"Prove it's the same subject"* to run the extension flow and see the
matching `sub`.
The fresh proof also confirms that the holder is present.

## Prerequisites

Register an OIDC app at <https://developer.ultidem.com> with:

- Redirect URI: `http://localhost:4011/login.php`
  (`login.php` sends and receives on the same URL)
- Scopes: `openid profile email`
- Grant types: `authorization_code`
- Register `verified_claims.age_over_18` and select **Accept low-assurance**
  (`verified_claims.assurance_level.low`) to allow age estimates and physical licences when the user opts in.

## Age check on your profile

**Also accept weaker checks: an age estimate or a physical driving licence** is off by default.
A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off.

After sign-in, check whether you’re over 18 with One or directly with the
extension. Both paths require the same One ID. The [age check](../ACCOUNT-VERIFICATION.md#age-check-on-your-profile)
keeps the strongest proof until it expires, for at most ten minutes.
Signing out clears it.

[age.php](age.php) keeps League’s state and PKCE verifier separate from
sign-in and checks the ID token without fetching UserInfo. PHP’s default
file session lock covers the entire check, including nonce consumption.

## Run with Docker (recommended)

```bash
cp .env.example .env   # fill in ULTIDEM_CLIENT_ID / ULTIDEM_CLIENT_SECRET
docker compose up --build
```

Compose starts two containers: this app and the `verifier` sidecar (built
from `../verifier-sidecar`), reachable only on the compose network.

## Run natively (PHP 8.1+, Composer, tested on PHP 8.4)

From this example's directory, start the sidecar in one terminal.
Use Node.js 22.13 or later. Leave it running at `http://127.0.0.1:4100`.

```bash
cd ../verifier-sidecar
npm install
node server.js
```

In a second terminal, start the app from this example's directory.

```bash
cp .env.example .env   # set the client ID and secret before starting
composer install
set -a; source .env; set +a
php -S 127.0.0.1:4011 router.php
```

Always supply `router.php`. It returns 404 for every path outside the allow-list.

Open <http://localhost:4011> and click **Sign in with One**.

Only `sub` is logged by default. Enable `DEBUG_CLAIMS=1` only for local debugging with test data.

## Tests

```bash
php test/lib_test.php
```

These cover the rules this example hand-ports from `@ultidem/sdk` instead of
delegating to the verifier sidecar: the canonical-origin rule (`https`, or
`http` only for loopback and `.onion`, enforced at startup), the
presentation-body ceiling (enforced on the bytes actually read) and the
client-binding check (this client, this issuer).

Both sign-in paths are exercised end to end, offline, by the conformance
suite every example passes (`../conformance/README.md`): a stand-in IdP, the
real sidecar, a headless browser and a test holder.

```bash
npm install --prefix ../verifier-sidecar
cd ../conformance
npm install
npx playwright install chromium
node run.mjs php-plain
```

## Where the integration lives

- [`lib.php`](lib.php) · discovery fetch + `GenericProvider` construction
  with **`pkceMethod: S256` (Ultidem requires PKCE)**; `verifyIdToken()`,
  which hands the ID token to the sidecar's `POST /token` (signature against
  the JWKS, issuer, audience, expiry); the
  direct sign-in code includes `appOrigin()` (the canonical origin rule),
  `clientBinding()` (this client's binding, fetched with the client
  credentials and cached in a temp file), `requestEntries()` (fact names →
  request entries via the sidecar's `POST /entries`), the file-backed
  presentation-request store (`mintPresentationRequest` /
  `takePresentationRequest`) and the sidecar call (`verifyPresentation`)
- [`login.php`](login.php) · both phases on one URL: redirect out (state +
  PKCE stashed in the session), then code exchange, ID-token verification via
  `verifyIdToken()`, and the userinfo fetch
- [`index.php`](index.php) · session display + local logout
- [`signin-errors.php`](signin-errors.php) keeps exceptions and upstream
  responses out of sign-in failure pages.
- `router.php` allows only the application routes and three public assets. Always run with this router.
- [`signin-request.php`](signin-request.php) · mints and stores the
  presentation request (503 `client_binding_unavailable` /
  `fact_definitions_unavailable` when it cannot)
- [`signin-verify.php`](signin-verify.php) · takes the stored request
  (consuming the nonce) and has the sidecar verify the presentation against it
- [`extension-signin.js`](extension-signin.js) · the browser side of the
  direct path: the `window.postMessage` handshake with the extension
  (`ULTIDEM_CREDENTIAL_PRESENT` → `ULTIDEM_CREDENTIAL_PRESENTED`, wire format
  from `@ultidem/sdk`)

## Users who leave, and step-up

There is no grant to poll: Ultidem keeps no per-user grant (the IdP holds
nothing but the pseudonymous `sub`), so it cannot tell you when a
user "disconnects". This app's session is its own. To check the user is still
present, ask for a fresh presentation and require the same `sub`. A user who
leaves is handled by your own account deletion and the data-rights endpoints.
See [`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md#when-a-user-leaves).

## How the direct extension sign-in works

```
page                         this backend               verifier sidecar     extension
 |  POST /signin/request         |                               |               |
 |------------------------------>|  POST /entries { email }      |               |
 |                               |------------------------------>|  fact IDs +   |
 |                               |   { credentials }             |  slot names   |
 |                               |<------------------------------|               |
 |                               |  mint { v: 2, origin, client, |               |
 |          { request }          |   nonce, credentials },       |               |
 |<------------------------------|   keep a copy                 |               |
 |                                                                               |
 |  postMessage ULTIDEM_CREDENTIAL_PRESENT { request }                           |
 |------------------------------------------------------------------------------>|
 |            ← user sees one consent row per credential →                       |  proofs over
 |                                                                               |  identity:core
 |  ULTIDEM_CREDENTIAL_PRESENTED { presentation }                                |  + email fact,
 |<------------------------------------------------------------------------------|  bound to
 |                                                                               |  origin+nonce
 |  POST /signin/verify { nonce, presentation }                  |               |  +request hash
 |------------------------------>|  take(nonce) → our request    |               |
 |                               |  POST /verify { request,      |               |
 |                               |    presentation, origin }     |               |
 |                               |------------------------------>|  verifySignIn |
 |                               |   { ok, sub, email,           |  Presentation |
 |                               |     credentials,              |               |
 |                               |     omitted }                 |  (offline)    |
 |   { sub, email, credentials } |<------------------------------|               |
 |<------------------------------|                               |               |
```

The only network calls during sign-in are the loopback hops to the sidecar
and, about once a day, the client-binding fetch from
`{issuer}/api/oauth/client-binding` (HTTP Basic with the client credentials,
cached until an hour before it expires). The sidecar's only network calls are
cached fetches of the issuer keys from
`{issuer}/.well-known/ultidem-credential-issuers` and of the fact definitions
from `https://one.ultidem.com/api/credentials/facts`.

Things worth knowing:

- **Why a sidecar.** The Node SDK runs alongside your app to verify BBS
  proofs. Your app stores the request, consumes the nonce once and decides
  whether to create a session. Bind the sidecar to loopback or a private
  network because your app relies on its verification result.
- **The `sub` matches the OAuth flow** because both are the same pseudonym,
  computed by the holder from its secret and your app's OAuth **client**
  (issuer + client ID), so every origin your client owns sees the same
  `sub`. That is why the request carries `client`: your client binding, a
  JWS the IdP signs listing your client's origins. The extension refuses a
  request whose binding does not list the page's origin, so register every
  origin you sign in from on the client.
- **The request is the server's, and so is the hash.** Every proof is bound
  to the origin, nonce, timestamp and digest of the exact request. The verifier recomputes
  the hash from the copy this server stored (bound to the PHP session by nonce), never from
  anything the page sends, so a presentation made for another request,
  another origin, or another moment fails with `INVALID_PROOF`. The nonce is
  consumed before verification; a replay finds no request.
- **Facts are asked for by name.** On the wire a fact (email, age, a
  citizenship) is the content hash of its published definition, with values
  named by slot (`v1`…). `SIGN_IN_FACTS` in `lib.php` names them the human
  way, `['fact' => 'email', 'disclose' => ['email'], 'maxAgeDays' => 365]`
 , and the sidecar's `POST /entries` turns that into the request entry from
  the published definitions, each rehashed to its ID. `disclose: []` proves a
  verified email exists without learning it; an empty list asks for nothing
  beyond identity. Each entry is one consent row the user reads. An age
  threshold is `['fact' => 'age', 'disclose' => ['over_18']]`, a citizenship
  `['fact' => 'citizen_gb', 'disclose' => ['citizen']]`, and a predicate is
  only ever disclosed as true; declined, not held and not established are
  indistinguishable.
- **`email` is verified by construction.** The value arrives as a disclosed
  message of an email credential the Ultidem email issuer signed after
  the user proved the address; the proof is what carries it. There is no
  `email_verified` flag to check. Passing `maxAgeDays` also discloses the
  month of verification and rejects anything older. A disclosed email *is* a
  correlator between the sites it is disclosed to. The scheme protects the
  binding, not the value; the consent prompt says so.
- **`ok` is not "everything was proven".** A requested credential the user
  declined or does not hold is
  simply absent, and the verifier reports its entry (the accept-set of fact
  ids) in `omitted`. Sign-in
  still succeeds on the identity proof alone, but anything that depended on
  a requested credential must check `omitted` (or `credentials`) before
  granting it.
- **Reason codes are stable**; the SDK returns one per failure
  (`CREDENTIAL_EXPIRED`, `ISSUER_NOT_ACCEPTED`, `INVALID_PROOF`, …), and this
  app adds `VERIFIER_UNAVAILABLE` (fail closed) and
  `NONCE_UNKNOWN_OR_REPLAYED`. Credentials come back named by their
  definition (`name: "email"`, `label`) with values keyed by value name
  (`disclosed.email`, `over_18`). Log them; show the user one generic failure.
- **Direct sign-in** requires JSON and the browser cookie issued with the request. A valid presentation alone does not identify the browser.
- **Local dev only works where the extension runs.** The extension's content
  script injects on `*.ultidem.com`, on origins whose owner has proven control
  (DNS or onion key), and on `localhost` / `127.0.0.1` with local access enabled.
  In the One extension, turn on **Settings → Advanced → Allow localhost pages**,
  then reload `http://localhost:4011`. Turn the setting off when done.
