# Sign in with One using Ruby (Rails + omniauth_openid_connect)

A deliberately tiny Rails app (no database, no assets) using
[`omniauth_openid_connect`](https://github.com/omniauth/omniauth_openid_connect).
The provider config is one initializer; the callback is one controller
action. The page displays the returned claims.

This example demonstrates **both** ways to sign a user in:

1. **OAuth redirect** with standard `authorization_code` + PKCE via OmniAuth's
   `openid_connect` strategy.
2. **Direct browser-extension sign-in** uses local verification without a redirect.
   This server creates a *presentation request* (a single-use nonce, this
   app's client binding, and the facts it wants to see). The One extension answers with an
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

- Redirect URI: `http://localhost:4010/auth/ultidem/callback`
  (OmniAuth's callback pattern is `/auth/<provider>/callback`)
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

[AgeOidc](app/services/age_oidc.rb) uses OmniAuth’s authorization and token
exchange with separate state and stops before UserInfo. Rails keeps sessions
in memory and locks each session from load through commit. Run one Puma
process for this demo. A restart clears sessions.

## Configure `.env`

For either run option, copy `.env.example` to `.env` and fill in the client ID and secret.
Generate a fresh `SESSION_SECRET` with `openssl rand -hex 32` and put it in `.env` before starting.

## Run with Docker (recommended)

```bash
docker compose up --build
```

Compose starts two containers: this app and the `verifier` sidecar (built
from `../verifier-sidecar`), reachable only on the compose network.

## Run natively (Ruby 3.4, Rails 8.1, Bundler)

From this example's directory, start the sidecar in one terminal.
Use Node.js 22.13 or later. Leave it running at `http://127.0.0.1:4100`.

```bash
cd ../verifier-sidecar
npm install
node server.js
```

In a second terminal, start the app from this example's directory.

```bash
bundle install
set -a; source .env; set +a
bundle exec puma -b tcp://0.0.0.0:4010
```

Open <http://localhost:4010>, click **Sign in with One**, approve with
your extension (or scan the QR with the One app), and watch the
console for the subject log.

Only `sub` is logged by default. Enable `DEBUG_CLAIMS=1` only for local debugging with test data.

## Tests

```bash
bundle exec ruby test/ultidem_presentation_verifier_test.rb
```

These cover the two rules this example hand-ports from `@ultidem/sdk`
instead of delegating to the verifier sidecar, the canonical-origin rule
(`https`, or `http` only for loopback and `.onion`) and the
presentation-body ceiling plus the client-binding cache, the sidecar calls
and the v2 request the store mints, with the network stubbed.

Both sign-in paths run end to end in CI, through the conformance suite every
example passes (`../conformance/README.md`): a stand-in IdP, the real
sidecar, a headless browser and a test holder.

```bash
npm install --prefix ../verifier-sidecar
cd ../conformance
npm install
npx playwright install chromium
node run.mjs ruby-rails
```

The canonical-origin rule is enforced at **startup**:
[`config/initializers/ultidem.rb`](config/initializers/ultidem.rb) touches
`UltidemPresentationVerifier.origin` during boot, so an insecure `APP_BASE_URL`
stops the app before it accepts sign-ins. CI checks the exit and error message.

The presentation-body ceiling is enforced on the bytes this action actually
reads with one Rack-shaped caveat worth stating plainly. Unlike the Go,
PHP, .NET and Python ports, which bound the request stream itself, **Rack and
Puma have already buffered the request body** (to memory, then to a tempfile)
before `SigninController#verify` runs. `read_limited` therefore bounds what
this action *re-materialises in Ruby and hands onward to the verifier*, it
does not bound what the server accepted off the socket. If you need the
socket-level bound in a Rails app, put it in front of Rails: a `client_max_body_size`
on the reverse proxy, or a Rack middleware that rejects on
`Content-Length`/reads `rack.input` with a cap before the router. This example
deliberately does not ship one, because the middleware would be the thing
under test rather than the rule the SDK defines.

## Where the integration lives

- [`config/initializers/omniauth.rb`](config/initializers/omniauth.rb) · the
  whole provider config: `discovery: true`, `pkce: true` (**Ultidem requires
  PKCE**), client ID/secret, redirect URI. The gem resolves endpoints from
  the discovery document.
- [`config/ultidem_sidecar_id_token.rb`](config/ultidem_sidecar_id_token.rb)
  sends the ID token to the sidecar for signature verification and checks
  the original UserInfo subject before OmniAuth can merge in ID-token claims.
- [`config/routes.rb`](config/routes.rb) · the callback route plus the
  direct sign-in routes
- [`app/controllers/sessions_controller.rb`](app/controllers/sessions_controller.rb)
  reads `request.env["omniauth.auth"]`, logs the subject, stores the session
- [`app/controllers/home_controller.rb`](app/controllers/home_controller.rb)
  the home and profile pages; local logout
- [`app/controllers/signin_controller.rb`](app/controllers/signin_controller.rb)
  `POST /signin/request` / `POST /signin/verify`: the direct extension
  path. It mints and stores the presentation request, then has the sidecar
  verify the presentation against the stored copy
- [`app/services/ultidem_presentation_request_store.rb`](app/services/ultidem_presentation_request_store.rb)
  the request store (single-use nonces)
- [`app/services/ultidem_presentation_verifier.rb`](app/services/ultidem_presentation_verifier.rb)
  the canonical-origin rule, `SIGN_IN_FACTS`, the client-binding cache, and
  the sidecar calls (`/entries`, `/verify`)
- [`public/extension-signin.js`](public/extension-signin.js) · the browser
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
 |                               |------------------------------>|               |
 |                               |<-- request entries (fact IDs) |               |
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
 |                               |     credentials, omitted }    |  (offline)    |
 |   { sub, email, credentials } |<------------------------------|               |
 |<------------------------------|                               |               |
```

The only network calls during sign-in are the loopback hops to the sidecar
and a cached fetch of this app's client binding; the sidecar's only network
calls are cached fetches of the issuer keys from
`{issuer}/.well-known/ultidem-credential-issuers` and the published fact
definitions from `https://one.ultidem.com/api/credentials/facts`.

Things worth knowing:

- **Why a sidecar.** The Node SDK runs alongside your app to verify BBS
  proofs. Your app stores the request, consumes the nonce once and decides
  whether to create a session. Bind the sidecar to loopback or a private
  network because your app relies on its verification result.
- **The request is v2 and names your client.** Subjects are keyed on the
  OAuth client, not the origin: the holder computes `sub` from its secret and
  `(issuer, client_id)`, so every origin your client's redirect URIs name
  sees the same `sub`, the same one the OAuth flow yields. The request's
  `client` member is `{ issuer, id, binding }`, where `binding` is a JWS the
  IdP signs listing your client's origins, fetched from
  `{issuer}/api/oauth/client-binding` with your client credentials (HTTP
  Basic, like the token endpoint) and cached until an hour before it expires
  (`ClientBindingCache`). The extension refuses a request whose binding does
  not list the page's origin. If the binding cannot be fetched,
  `POST /signin/request` answers 503 `client_binding_unavailable`.
- **The request is the server's, and so is the hash.** Every proof is bound
  to the origin, nonce, timestamp and digest of the exact request. The verifier recomputes
  the hash from the copy this server stored, never from anything the page
  sends, so a presentation made for another request, another origin, or
  another moment fails with `INVALID_PROOF`. The nonce is consumed before
  verification; a replay finds no request.
- **Facts are asked for by name.** On the wire a fact (email, age, a
  citizenship) is the content hash of its definition document, and its
  values are slots (`v1`…). `SIGN_IN_FACTS` in
  `ultidem_presentation_verifier.rb` names them by name, for example
  `{ "fact" => "email", "disclose" => ["email"], "maxAgeDays" => 365 }`,
  and the sidecar's `POST /entries` turns that into the request entries from
  the published definitions, each rehashed to its ID (see
  [`../verifier-sidecar`](../verifier-sidecar)). An unknown fact, or a
  sidecar without definitions, is a 503 `fact_definitions_unavailable`.
- **Ask only for what you need.** `disclose: []` proves a verified email
  exists without learning it; an empty list asks for nothing beyond
  identity. Each entry is one consent row the user reads. An age threshold is
  `{ "fact" => "age", "disclose" => ["over_18"] }`, a citizenship
  `{ "fact" => "citizen_gb", "disclose" => ["citizen"] }`, and a predicate
  is only ever disclosed as true; declined, not held and not established are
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
  simply absent, and the verifier reports its entry (the accept-set of fact
  ids) in `omitted`. Verified credentials come back named by fact (`name`,
  `label`) with values keyed by value name (`email`, `over_18`). Sign-in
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
  then reload `http://localhost:4010`. Turn the setting off when done.
