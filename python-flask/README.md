# Sign in with One using Python (Flask + Authlib)

Minimal Flask app using [Authlib](https://docs.authlib.org)'s Flask client
with the authorization-code flow + PKCE. The page displays the returned claims.

This example demonstrates **both** ways to sign a user in:

1. **OAuth redirect** with standard `authorization_code` + PKCE via Authlib's
   Flask client.
2. **Direct browser-extension sign-in** starts when the app saves a request with a
   single-use nonce and its signed client binding. The One extension asks
   for consent and returns proofs bound to that request and site origin.
   The [sidecar](../verifier-sidecar/) uses the Node SDK to turn fact names
   into entries at `/entries` and verify the proofs at `/verify`. The app
   consumes the nonce once, checks the result and manages the session.

   Your app receives a pseudonym (`sub`) and the values the person shares.
   Each app gets a different pseudonym, so sign-in itself does not link
   accounts. Sharing an email address can still link them.

Both paths yield the **same `sub`** for the same One ID: the pseudonym is a
function of the user's secret and your app's OAuth client, whichever flow
carries it. `/profile` demonstrates this live: after an OAuth sign-in, click *"Prove
it's the same subject"* to run the extension flow and see the matching `sub`.
The fresh proof also confirms that the holder is present.

## Prerequisites

Register an OIDC app at <https://developer.ultidem.com> with:

- Redirect URI: `http://localhost:4003/callback`
- Scopes: `openid profile email`
- Grant types: `authorization_code`
- For the profile check, register `verified_claims.age_over_18`. Select
  **Accept low-assurance** (`verified_claims.assurance_level.low`) to offer
  the extra option over OpenID Connect.

## Age check on your profile

**Also accept weaker checks: an age estimate or a physical driving licence** is off by default.
A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off.

After signing in, check whether you’re over 18 with One or directly with
the extension. Both paths require the same One ID. The check leaves your profile
unchanged and keeps the result for at most ten minutes or until logout.

[`age_check.py`](age_check.py) keeps challenges and results in memory
under a random per-login ID in the signed cookie. Run one process for this
demo. Multiple workers need a shared store with atomic challenge consumption
and proof updates. See the [age check rules](../ACCOUNT-VERIFICATION.md#age-check-on-your-profile).

## Configure `.env`

For either run option, copy `.env.example` to `.env` and fill in the client ID and secret.
Generate a fresh `SESSION_SECRET` with `openssl rand -hex 32` and put it in `.env` before starting.

## Run with Docker (recommended)

```bash
docker compose up --build
```

Compose builds and starts the app and [verifier sidecar](../verifier-sidecar/).

## Run natively

From this example's directory, start the sidecar in one terminal.
Use Node.js 22.13 or later. Leave it running at `http://127.0.0.1:4100`.

```bash
cd ../verifier-sidecar
npm install
node server.js
```

In a second terminal, start the app from this example's directory.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
set -a; source .env; set +a
python app.py
```

Open <http://localhost:4003>, click **Sign in with One**, approve with
your extension (or scan the QR with the One app), and watch the
console for the subject log.

Only `sub` is logged by default. Enable `DEBUG_CLAIMS=1` only for local debugging with test data.

## Tests

```bash
python -m unittest test_ultidem_verify
```

These cover the rules this example hand-ports from `@ultidem/sdk` instead of
delegating to the verifier sidecar, the canonical-origin rule (`https`, or
`http` only for loopback and `.onion`, enforced at startup) and the
presentation-body ceiling (enforced on the bytes actually read), and, against
loopback stubs, the client-binding cache, the v2 request it mints with the
sidecar's entries, and the verdict pass-through. CI also runs the
conformance suite that every example passes (`../conformance`): both sign-in
paths end to end, against the real sidecar and a stand-in IdP.
`ultidem_verify.py` is byte-identical in python-django and python-fastapi
(`scripts/check-shared-copies.sh` enforces that), so this one suite covers
all three.

## Where the integration lives

- [`app.py`](app.py) · the OAuth flow (Authlib), the `/signin/request` and
  `/signin/verify` endpoints of the direct path
- [`ultidem_verify.py`](ultidem_verify.py) · the presentation-request store
  (single-use nonces), the client-binding cache, the sidecar client
  (`/entries`, `/verify`). ONE
  identical copy of this file lives in each of the three Python examples.
- [`static/extension-signin.js`](static/extension-signin.js) · the browser
  side of the direct path: the `window.postMessage` handshake with the
  extension (`ULTIDEM_CREDENTIAL_PRESENT` → `ULTIDEM_CREDENTIAL_PRESENTED`,
  wire format from `@ultidem/sdk`)

Notes: profile fields are user-controlled and may be absent. Use `.get()`.
`sub` is your app's (client-keyed) pseudonym for the user. See
[`../docs/CONCEPTS.md`](../docs/CONCEPTS.md).

## How the direct extension sign-in works

```
page                     this backend                extension      sidecar
 |  POST /signin/request      |  client binding (cached) |             |
 |--------------------------->|  POST /entries {email} -------------->|
 |                            |  <------- [{ facts, disclose }] -------|
 |        { request }         |  mint { v: 2, origin,    |             |
 |<---------------------------|  client, nonce, creds }, |             |
 |                            |  keep a copy             |             |
 |  postMessage ULTIDEM_CREDENTIAL_PRESENT { request }   |             |
 |------------------------------------------------------>|             |
 |     ← user sees one consent row per credential →      | proofs over |
 |                                                       | identity:core
 |  ULTIDEM_CREDENTIAL_PRESENTED { presentation }        | + email,    |
 |<------------------------------------------------------| bound to    |
 |                                                       | origin+nonce|
 |  POST /signin/verify { nonce, presentation }          | +req hash   |
 |--------------------------->|  take(nonce) → our request             |
 |                            |  POST /verify { request,               |
 |                            |    presentation, origin }              |
 |                            |--------------------------------------->|
 |                            |   { ok, sub, email, credentials,       |
 |  { sub, email, ... }       |     omitted }                          |
 |<---------------------------|<---------------------------------------|
```

The only network calls are cached: this app fetches its client binding from
`{issuer}/api/oauth/client-binding` (HTTP Basic with the client credentials,
kept until an hour before it expires), and the sidecar fetches the issuer
keys from `{issuer}/.well-known/ultidem-credential-issuers` and the fact
definitions from `https://one.ultidem.com/api/credentials/facts`. Verification
itself is offline. A request that cannot get either answers `503`
`{"error": "client_binding_unavailable"}` or
`{"error": "fact_definitions_unavailable"}` rather than a request the
extension would refuse.

Things worth knowing:

- **The `sub` matches the OAuth flow** because both are the same pseudonym,
  computed by the holder from its secret and your app's OAuth client
  (issuer + `client_id`), so every origin your client's redirect URIs name
  sees the same `sub`. The request names the client and carries its
  **client binding**, a JWS the IdP signs listing your client's origins,
  and the extension refuses a request whose binding does not list the page's
  origin. `ClientBindingCache` in `ultidem_verify.py` fetches and caches it.
- **The request is the server's, and so is the hash.** Every proof is bound
  to the origin, nonce, timestamp and digest of the exact request. The sidecar recomputes
  the hash from the copy this server stored, never from anything the page
  sends, so a presentation made for another request, another origin, or
  another moment fails with `INVALID_PROOF`. The nonce is consumed before
  verification; a replay finds no request.
- **Ask only for what you need, by fact name.** Facts are named on the wire
  by the content hash of their published definition, with values by slot;
  `SIGN_IN_FACTS` in `ultidem_verify.py` names them by name, for example
  `{"fact": "email", "disclose": ["email"], "maxAgeDays": 365}`, and the
  sidecar's `POST /entries` turns that into the request entries, from
  definitions it rehashes to their IDs. `disclose: []` proves a verified
  email exists without learning it; an empty list asks for nothing beyond
  identity. Each entry is one consent row the user reads. An age threshold is
  `{"fact": "age", "disclose": ["over_18"]}`, a citizenship
  `{"fact": "citizen_gb", "disclose": ["citizen"]}`, and a predicate is
  only ever disclosed as true; declined, not held and not established are
  indistinguishable.
- **`email` is verified by construction.** The value arrives as a disclosed
  message of an `email` credential the Ultidem email issuer signed after
  the user proved the address; the proof is what carries it. There is no
  `email_verified` flag to check. Passing `maxAgeDays` also discloses the
  month of verification and rejects anything older. Note that a disclosed
  email *is* a correlator between the sites it is disclosed to. The scheme
  protects the binding, not the value; the consent prompt says so.
- **`ok` is not "everything was proven".** A requested credential the user
  declined or does not hold is
  simply absent, and the verifier reports its entry (as the accept-set of
  fact IDs) in `omitted`. Sign-in
  still succeeds on the identity proof alone, but anything that depended on
  a requested credential must check `omitted` (or `credentials`) before
  granting it.
- **Reason codes are stable**; one per failure (`CREDENTIAL_EXPIRED`,
  `ISSUER_NOT_ACCEPTED`, `INVALID_PROOF`, …). Log them; show the user one
  generic failure. `VERIFIER_UNAVAILABLE` means the sidecar could not be
  reached. Fail closed, never accept a sign-in the verifier did not confirm.
- **Local dev only works where the extension runs.** The extension's content
  script injects on `*.ultidem.com`, on origins whose owner has proven control
  (DNS or onion key), and on `localhost` / `127.0.0.1` with local access enabled.
  In the One extension, turn on **Settings → Advanced → Allow localhost pages**,
  then reload `http://localhost:4003`. Turn the setting off when done.

## Users who leave, and step-up

There is no grant to poll: Ultidem keeps no per-user grant (the IdP holds
nothing but the pseudonymous `sub`), so it cannot tell you when a
user "disconnects". This app's session is its own. To check the user is still
present, ask for a fresh presentation and require the same `sub`. A user who
leaves is handled by your own account deletion and the data-rights endpoints.
See [`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md#when-a-user-leaves).
