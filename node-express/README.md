# Sign in with One using Node.js (Express + openid-client)

Minimal Express app using [`openid-client`](https://github.com/panva/openid-client)
(v6) with the authorization-code flow + PKCE. The page displays the returned claims.

This example demonstrates **both** ways to sign a user in:

1. **OAuth redirect** with standard `authorization_code` + PKCE via
   `openid-client`.
2. **Direct browser-extension sign-in** uses local verification without a redirect.
   This server creates a *presentation request* (a single-use nonce plus the
   credentials it wants to see). The One extension answers with an
   **anonymous-credential presentation** (zero-knowledge proofs over the
   credentials it holds, bound to this origin and that request). This
   server verifies it **offline** with
   [`@ultidem/sdk`](https://github.com/Ultidem/ultidem-node-sdk)'s
   `verifySignInPresentationWithProvenance`.

   Your app receives a pseudonym (`sub`) and the values the person shares.
   Each app gets a different pseudonym, so sign-in itself does not link
   accounts. Sharing an email address can still link them.

Both paths yield the **same `sub`** for the same One ID: the pseudonym is a
function of the user's secret and your client (IdP issuer + `client_id`), whichever flow carries
it. `/profile` demonstrates this live: after an OAuth sign-in, click *"Prove
it's the same subject"* to run the extension flow and see the matching `sub`.
The fresh proof also confirms that the holder is present.

After either sign-in, try **Age check** on your profile. This result stays
in your session. For the full set of account checks, open **Verification checks**. `/verify` asks the extension to prove any of:

| Check | Fact asked for | Disclosed to this app |
|---|---|---|
| Over 16 / 18 / 21 (one per check) | `age`, optionally `age_low` and `age_estimate` | `over_16`, `over_18` or `over_21` (a predicate, only ever `1`; no date of birth) |
| Citizenship (US, UK, Canada, Australia, New Zealand, any number) | `citizen_us`, `citizen_gb`, `citizen_ca`, `citizen_au`, `citizen_nz` (`VERIFY_CITIZENSHIPS` sets the list) | `citizen` (predicate) |
| Legal name, or legal name and date of birth (one or the other) | `document_identity`, optionally `document_identity_low` | `given_name`, `family_name` from the document plus `birthdate` for the second; with the first, the date of birth in the same credential stays hidden |
| Verified email | `email` | `email` (and the month it was verified) |

The same checks run two ways. **With the extension**, this server asks the
extension directly and verifies the proofs itself (below). **With the One
app**, it is plain OpenID Connect for Identity Assurance: `GET /verify/oidc`
sends an authorization request whose `claims` parameter asks for
`verified_claims` (`age_over_18`, `nationalities` with `values`,
`given_name`/`family_name`/`birthdate`), Ultidem's sign-in page (QR code for the
phone, or the extension) verifies the proofs, and the signed ID token comes back
with a standard `verified_claims` object that `/callback` reads. The app's
registration must list the verified claims it may ask for
(`verified_claims.given_name`, `verified_claims.age_over_18`,
`verified_claims.nationalities`, …).

Each is a zero-knowledge proof over a credential an Ultidem issuer signed
(the One app reads citizenship and name from a passport chip),
verified offline here and bound to the same `sub`. When you are signed in,
passing checks are kept on your account, and `/restricted/16`, `/18` and `/21`
are age-gated areas enforced server-side; strong proof of a higher threshold opens the
lower areas too. Age asks for one threshold per check: a single request for
both `over_18` and `over_21` would get no proof at all from a 19-year-old,
because an unestablished predicate cannot be disclosed and the holder omits
the whole credential.

**Also accept weaker checks: an age estimate or a physical driving licence** is off by default.
A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off.

On `/verify` the option applies to age, legal name and date of birth on
both paths. An estimate proves only age. A physical licence can also prove
name and date of birth. Citizenship needs a passport scanned in the One app and matched to your face.
A US passport with a verified government signature and live face match
qualifies as `substantial`. Weaker evidence never opens a restricted area
or replaces a stronger unexpired proof.

The extension tries `age`, `age_low` and `age_estimate` in one row when the
option is on. A document row offers `document_identity` followed by
`document_identity_low` with the same disclosure slots. For OpenID Connect,
register **Accept low-assurance** (`verified_claims.assurance_level.low`).
The provider applies one minimum across the request. The callback checks
each result against the minimum saved for that check.
See [Strength of evidence](../ACCOUNT-VERIFICATION.md#strength-of-evidence-what-actually-backs-an-age-or-identity-claim).

## Prerequisites

Register an OIDC app at <https://developer.ultidem.com> with:

- Redirect URI: `http://localhost:4001/callback`
- Scopes: `openid profile email`
- For the [profile age check](../ACCOUNT-VERIFICATION.md#age-check-on-your-profile),
  select `verified_claims.age_over_18` and **Accept low-assurance** for the
  optional estimate or physical driving licence.
- Grant types: `authorization_code`

## Configure `.env`

For either run option, copy `.env.example` to `.env` and fill in the client ID and secret.
Generate a fresh `SESSION_SECRET` with `openssl rand -hex 32` and put it in `.env` before starting.

## Run with Docker (recommended)

```bash
docker compose up --build
```

## Run natively

Use Node.js 22.13 or later. `npm install` includes `@ultidem/sdk`.

```bash
npm install
node --env-file=.env server.js
```

Open <http://localhost:4001>, click **Sign in with One**, approve with
your extension (or scan the QR with the One app), and view your profile.

Only `sub` is logged by default. Enable `DEBUG_CLAIMS=1` only for local debugging with test data. The debug output looks like this.

```
================ Sign in with One ================
sub          : nym_…
name         : Ada Lovelace
given_name   : Ada
family_name  : Lovelace
email        : ada@example.com
--- full ID token claims ---
{ ... }
--- userinfo response ---
{ ... }
=================================================
```

## Where the integration lives

Everything is in [`server.js`](server.js):

- `client.discovery(...)` · reads the issuer's discovery document once
- `GET /login` · generates PKCE verifier + state, redirects to Ultidem
- `GET /callback` · `authorizationCodeGrant(...)` exchanges the code
  (validates state, PKCE and the ID-token claims), `IdTokenVerifier`
  checks its ML-DSA-87 signature against the JWKS with `@ultidem/sdk`, then
  `fetchUserInfo(...)` pulls the userinfo claims
- `POST /logout` · clears the local session (Ultidem itself is sessionless)
- `accounts` · this app's users keyed on `sub`, which both sign-in paths
  yield. Claims are merged, never overwritten: a returning OAuth sign-in may
  be authentication-only (just `sub`) and a direct sign-in discloses only what
  was asked for. In memory here; a real app uses its database
- `POST /signin/verify` also signs the user in. It mints the session and
  sends the page to `/profile`. On a page that is already signed in it is the
  possession proof instead, and never swaps the account
- `POST /signin/request` / `POST /signin/verify` · the direct extension
  path: mints and stores the presentation request, then verifies the
  presentation offline against the issuer keys
- `GET /verify`, `POST /verify/request` / `POST /verify/submit` · the
  verification checks (`VERIFICATION_CHECKS`): one request entry per ticked
  check, verified like a sign-in, verdicts read back off the verified proofs
  using the server's own copy of the request; `GET /restricted/:age` gates on them
- [`ultidem-verify.js`](ultidem-verify.js) · the request store (single-use
  nonces), the issuer-key cache, the fact catalogue (`FactCatalog` /
  `factSnapshotFrom`), the `verifySignInPresentationWithProvenance` call, the
  canonical-origin rule (`appOriginOf`, called at startup: the server refuses
  to start with an insecure origin) and the
  presentation-body ceiling
- [`public/extension-signin.js`](public/extension-signin.js) · the browser
  side of the direct path: the `window.postMessage` handshake with the
  extension (`ULTIDEM_CREDENTIAL_PRESENT` → `ULTIDEM_CREDENTIAL_PRESENTED`,
  wire format from `@ultidem/sdk`)
- [`public/one-signin-inline.js`](public/one-signin-inline.js) · the
  button's Redirect/Inline switch (`@ultidem/sdk/button`, bundled; shared by
  every example). Inline works only on a domain verified at
  developer.ultidem.com; see the repo README, "Redirect or inline"
- [`public/verify.js`](public/verify.js) · the browser side of the checks
- [`public/style.css`](public/style.css) · the pages' styling (plain CSS,
  light and dark, no build step); nothing in it is needed by the integration
- [`smoke.mjs`](smoke.mjs) · `npm run smoke`: an offline test that issues
  identity, email, age and document-name credentials from test-only issuers,
  builds presentations and checks the verifier accepts them, rejects replays,
  other origins and other requests, reports unproven facts in `omitted`, and
  drops a fact definition that does not hash to its ID plus the body ceiling
  over a real Express stack

The presentation-body ceiling is enforced on the bytes actually read:
`express.json({ limit })` stops reading at the ceiling (a chunked body has no
`Content-Length` to consult, and the header is attacker-authored anyway) and
raises `entity.too.large`. `presentationBodyLimitErrorHandler`, mounted right
after the parser, turns that into the wire contract's
`{ verified: false, reason: "PRESENTATION_TOO_LARGE" }` on `/signin/verify`,
without it Express answers its generic HTML 413, which the sign-in client
cannot read. Every other route keeps Express's own error path.

## Users who leave, and step-up

There is no grant to poll: Ultidem keeps no per-user grant (the
IdP holds nothing but the pseudonymous `sub`), so it cannot tell you
when a user "disconnects". This app's session is its own. To check the user
is still present, ask for a fresh presentation and require the same `sub` (the
"Same subject, no redirect" card). A user who leaves is handled by your own
account deletion and the data-rights endpoints. See
[`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md#when-a-user-leaves).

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
  several origins (`www.` and `app.`, say): every one of them sees the same
  `sub`.
- **Every request carries a client binding.** A page could name any
  `client_id`, so the extension only computes the pseudonym for a client the
  IdP vouches for on the page's origin: a JWS listing your registered
  redirect-URI origins. `ClientBindingCache` fetches it from
  `{issuer}/api/oauth/client-binding` with your client credentials and keeps
  it for a day; the extension verifies it against the IdP's JWKS.
- **The request is the server's, and so is the hash.** Every proof is bound
  to the origin, nonce, timestamp and digest of the exact request. The verifier recomputes
  the hash from the copy it stored, never from anything the page sends, so a
  presentation made for another request, another origin, or another moment
  fails with `INVALID_PROOF`. The nonce is consumed before verification;
  a replay finds no request.
- **Facts are named by content hash.** On the wire a request names a fact by
  the content hash of its published definition document and a value by its
  slot (`v1`…), e.g. `{ "facts": ["2c9693f0…"], "disclose": ["v3"] }` for
  `over_18`. `facts.entry("age", ["over_18"])` builds that from human names.
  The catalogue checks each definition against
  its ID. Pin trusted `{ factId, definition }` pairs with `factSnapshotFrom`
  when you need to control exactly which revisions the app accepts.
- **Ask only for what you need.** `signInCredentials` in `server.js` asks for
  `email` with the `email` value disclosed. `disclose: []` proves a verified
  email exists without learning it; leaving the list empty asks for nothing
  beyond identity. Each entry is one consent row the user reads. A predicate
  (`over_18`, `citizen`) is only ever disclosed as true; declined, not held
  and not established are indistinguishable, so a check that did not pass
  is `not_proven`, never "false".
- **`email` is verified by construction.** The value arrives as a disclosed
  message of an `email` credential the Ultidem email issuer signed after
  the user proved the address; the proof is what carries it. There is no
  `email_verified` flag to check. Passing `maxAgeDays` also discloses the
  month of verification and rejects anything older. Note that a disclosed
  email *is* a correlator between the sites it is disclosed to. The scheme
  protects the binding, not the value; the consent prompt says so.
- **`ok` is not "everything was proven".** A requested credential the user
  declined or does not hold is
  simply absent, and the verifier reports its accept-set in `omitted`. Sign-in
  still succeeds on the identity proof alone, but anything that depended on
  a requested credential must check `omitted` (or `credentials`) before
  granting it.
- **Reason codes are stable**; the SDK returns one per failure
  (`CREDENTIAL_EXPIRED`, `ISSUER_NOT_ACCEPTED`, `INVALID_PROOF`, …). Log them;
  show a fixed message for actionable reasons and a generic failure otherwise.
- **Local dev only works where the extension runs.** The extension's content
  script injects on `*.ultidem.com`, on origins whose owner has proven control
  (DNS or onion key), and on `localhost` / `127.0.0.1` with local access enabled.
  In the One extension, turn on **Settings → Advanced → Allow localhost pages**,
  then reload `http://localhost:4001`. Turn the setting off when done.

Age checks require a positive predicate. Restricted areas also require at least substantial assurance. Approvals expire after ten minutes or at credential or ID-token expiry, whichever comes first.
