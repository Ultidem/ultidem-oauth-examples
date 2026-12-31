# Sign in with One using .NET (ASP.NET Core minimal API)

ASP.NET Core 10 minimal API using the framework's built-in
`Microsoft.AspNetCore.Authentication.OpenIdConnect` handler with the
authorization-code flow + PKCE. The page displays the returned claims.

This example demonstrates **both** ways to sign a user in:

1. **OAuth redirect** with standard `authorization_code` + PKCE via the
   `OpenIdConnect` handler.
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
function of the user's secret and your OAuth client, whichever flow carries
it. `/profile` demonstrates this live: after an OAuth sign-in, click *"Prove
it's the same subject"* to run the extension flow and see the matching `sub`.
The fresh proof also confirms that the holder is present.

## Prerequisites

Register an OIDC app at <https://developer.ultidem.com> with:

- Redirect URI: `http://localhost:4012/callback`
- Scopes: `openid profile email`
- Grant types: `authorization_code`
- Register `verified_claims.age_over_18`. Select **Accept low-assurance**
  (`verified_claims.assurance_level.low`) to offer the optional lower
  assurance level over OpenID Connect.

## Run with Docker (recommended)

```bash
cp .env.example .env   # fill in ULTIDEM_CLIENT_ID / ULTIDEM_CLIENT_SECRET
docker compose up --build
```

Compose starts two containers: this app and the `verifier` sidecar (built
from `../verifier-sidecar`), reachable only on the compose network.

## Run natively (.NET 10 SDK)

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
set -a; source .env; set +a
dotnet run
```

Open <http://localhost:4012>, click **Sign in with One**, approve with
your extension (or scan the QR with the One app), and watch the
console for the subject log.

Only `sub` is logged by default. Enable `DEBUG_CLAIMS=1` only for local debugging with test data.

## Tests

```bash
dotnet build -c Release
APP_BASE_URL=http://app.example.com dotnet run --no-build -c Release   # must FAIL
```

`CanonicalOrigin` hand-ports the SDK's rule, `https`, or `http` only for
loopback and `.onion`, and runs before the host is built, so a site on plain
http anywhere else refuses to start rather than failing at its users' first
sign-in. CI asserts that non-zero exit AND that stderr names this rule, a startup that failed for some other reason would otherwise pass the guard. The presentation-body ceiling is
enforced on the bytes actually read (`ReadLimitedAsync`), not on the
attacker-authored `Content-Length`.

## Age check on your profile

**Also accept weaker checks: an age estimate or a physical driving licence** is off by default.
A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off.

After signing in, choose **Check with One** or **Check with the One extension**.
Both ask only whether you are over 18. The [age check](../ACCOUNT-VERIFICATION.md#age-check-on-your-profile)
must match your signed-in One ID. The proof lasts at most ten minutes
and clears on sign-out.

[AgeCheck.cs](AgeCheck.cs) uses a second OpenID Connect scheme with the
same callback and signature validator. It skips UserInfo and handles the
validated ticket before the handler can replace the login cookie. That
cookie holds a random handle to the in-memory age session. Use a shared
store with atomic updates across multiple instances.

## Where the integration lives

- [`Program.cs`](Program.cs):
  - `AddOpenIdConnect(...)` · `Authority` = the issuer; the handler reads the
    discovery document, runs code + PKCE, validates the ID token (its
    ML-DSA-87 signature through the sidecar: `SignatureValidator`, see
    `SidecarIdToken.cs`), and (with `GetClaimsFromUserInfoEndpoint`) pulls
    userinfo. `MapInboundClaims = false` keeps the standard claim names
    (`sub`, `email`, `given_name`) instead of legacy SOAP URIs
  - `/login` · challenges the OIDC scheme; `/callback` is the handler's
    `CallbackPath`. Pushed authorization requests are disabled so the browser
    sends the authorization parameters directly to the provider.
    The callback URL and secure cookie policy come from `APP_BASE_URL`
    without relying on forwarded headers.
  - `/logout` · clears this app's cookie (Ultidem itself is sessionless)
  - `POST /signin/request` / `POST /signin/verify` · the direct extension
    path: mints and stores the presentation request, then has the sidecar
    verify the presentation against the stored copy
- [`PresentationRequestStore.cs`](PresentationRequestStore.cs) · mints the v2
  request (client binding + entries from the sidecar's `POST /entries`) and
  stores it by single-use nonce
- [`ClientBindingCache.cs`](ClientBindingCache.cs) · this app's client
  binding, fetched from the IdP with the client credentials and cached
- [`wwwroot/extension-signin.js`](wwwroot/extension-signin.js) · the browser
  side of the direct path: the `window.postMessage` handshake with the
  extension (`ULTIDEM_CREDENTIAL_PRESENT` → `ULTIDEM_CREDENTIAL_PRESENTED`,
  wire format from `@ultidem/sdk`)

Profile fields are user-controlled and may be absent. `sub` is pairwise
(unique to your app). See [`../docs/CONCEPTS.md`](../docs/CONCEPTS.md).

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
 |                               |<------------------------------|  slot names   |
 |          { request }          |  mint { v: 2, origin, client, |               |
 |<------------------------------|   nonce, credentials }, keep  |               |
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
 |                               |     credentials, omitted }    |  (offline)    |
 |   { sub, email, credentials } |<------------------------------|               |
 |<------------------------------|                               |               |
```

The only network calls during sign-in are the loopback hops to the sidecar;
the sidecar's only network calls are cached fetches of the issuer keys from
`{issuer}/.well-known/ultidem-credential-issuers` and of the published fact
definitions (`ULTIDEM_FACTS_URL`, default
`https://one.ultidem.com/api/credentials/facts`). This app's own one is the
client binding, fetched from `{issuer}/api/oauth/client-binding` with the
client credentials (HTTP Basic) and cached until an hour before it expires.

Things worth knowing:

- **Why a sidecar.** The Node SDK runs alongside your app to verify BBS
  proofs. Your app stores the request, consumes the nonce once and decides
  whether to create a session. Bind the sidecar to loopback or a private
  network because your app relies on its verification result.
- **The request is v2 and names your client.** `{ "v": 2, origin, client:
  { issuer, id, binding }, nonce, credentials }`. Subjects are keyed on the
  OAuth client, so the `sub` matches the OAuth flow and is the same on every
  origin your client's redirect URIs name. The binding is a JWS the IdP signs
  listing those origins; the extension refuses a request whose binding does
  not list the page's origin. `/signin/request` answers 503
  `client_binding_unavailable` when it cannot be fetched (wrong client
  credentials, or a `ULTIDEM_ISSUER_URI` that is not the binding's issuer),
  and `fact_definitions_unavailable` when the sidecar cannot build entries.
- **The request is the server's, and so is the hash.** Every proof is bound
  to the origin, nonce, timestamp and digest of the exact request. The verifier recomputes
  the hash from the copy this server stored, never from anything the page
  sends, so a presentation made for another request, another origin, or
  another moment fails with `INVALID_PROOF`. The nonce is consumed before
  verification; a replay finds no request.
- **Ask only for what you need, by fact name.** `signInFacts` in
  `Program.cs` asks for the `email` fact with `disclose: ["email"]`. On the
  wire a fact is the content hash of its definition document and values are
  slots (`v1`…); the sidecar's `POST /entries` turns names into that form
  from the published definitions, each rehashed to its ID. `disclose: []`
  proves a verified email exists without learning it; an empty list asks for
  nothing beyond identity. Each entry is one consent row the user reads. An
  age threshold is `{"fact":"age","disclose":["over_18"]}`, a citizenship
  `{"fact":"citizen_gb","disclose":["citizen"]}`, and a predicate is only
  ever disclosed as true; declined, not held and not established are
  indistinguishable.
- **`email` is verified by construction.** The value arrives as a disclosed
  message of an `email` credential the Ultidem email issuer signed after
  the user proved the address; the proof is what carries it. There is no
  `email_verified` flag to check. Passing `maxAgeDays` also discloses the
  month of verification and rejects anything older. A disclosed email *is* a
  correlator between the sites it is disclosed to. The scheme protects the
  binding, not the value; the consent prompt says so.
- **`ok` is not "everything was proven".** A requested credential the user
  declined or does not hold is
  simply absent, and the verifier reports its entry (as its accept-set of
  fact IDs) in `omitted`. Verified credentials come back named by fact
  (`name`, `label`) with values keyed by value name (`email`, `over_18`). Sign-in
  still succeeds on the identity proof alone, but anything that depended on
  a requested credential must check `omitted` (or `credentials`) before
  granting it.
- **Reason codes are stable**; the SDK returns one per failure
  (`CREDENTIAL_EXPIRED`, `ISSUER_NOT_ACCEPTED`, `INVALID_PROOF`, …), and this
  app adds `VERIFIER_UNAVAILABLE` (fail closed) and
  `NONCE_UNKNOWN_OR_REPLAYED`. Log them; show the user one generic failure.
- **Direct sign-in** requires JSON and the browser cookie issued with the request. A valid presentation alone does not identify the browser.
- **Local dev only works where the extension runs.** The extension's content
  script injects on `*.ultidem.com`, on origins whose owner has proven control
  (DNS or onion key), and on `localhost` / `127.0.0.1` with local access enabled.
  In the One extension, turn on **Settings → Advanced → Allow localhost pages**,
  then reload `http://localhost:4012`. Turn the setting off when done.
