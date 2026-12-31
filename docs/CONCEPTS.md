# Sign in with One — concepts worth knowing

Everything here applies to every example in this repo, regardless of language.

## How users actually sign in

Ultidem's IdP (`oauth.ultidem.com`) is **stateless and sessionless**: there is
no Ultidem account password and no "logged in to Ultidem" cookie. When your
app redirects a user to the authorization endpoint, the consent page asks the
user to approve **that specific request** with a fresh anonymous-credential
proof from their One ID, either:

- with the **One browser extension** on the same machine, or
- by scanning a **QR code with the One app** ("sign in with your
  phone").

Once the request is approved, the flow continues exactly like any OIDC
provider: your app receives an authorization `code`, exchanges it at the token
endpoint, and gets back an ID token + access token. Your OAuth library never
sees any of the proof machinery.

Practical consequences:

- There is nothing to "log out of" on the Ultidem side — logout is purely
  local to your app (clear your session).
- Every sign-in requires a fresh user approval, and there are **no refresh
  tokens**: the provider hands you identity claims once and keeps no
  long-lived credential. Mint your own session (cookie/JWT) with whatever
  lifetime your app needs, and send the user back through sign-in when you
  want re-verified or updated claims.

## Returning sign-ins are authentication-only (read this!)

The FIRST time a user approves your app, they pick which claims to share and
the token carries them. On LATER sign-ins the user's device offers a one-tap
"sign in again" that re-proves identity **without re-disclosing anything**:

- The token response `scope` is just `openid`, the ID token carries only
  `sub` (plus standard JWT fields), and userinfo returns only `sub`.
- **Match the user by `sub` and merge, don't overwrite**: never null out
  stored profile fields just because a login's claims are absent. Absent
  claims on a returning login means "already provided", not "revoked".
- If you genuinely need fresh claims (e.g. a "re-verify your details" flow),
  send `prompt=consent` on the authorize request — that forces the full
  consent screen. People can also choose to share updated details themselves.
  Always allow for missing optional claims.
- `prompt=none` always fails with `error=interaction_required`: the provider
  is sessionless, so silent authentication does not exist.

## Pairwise subjects (`sub`)

One advertises `subject_types_supported: ["pairwise"]`. The subject (`sub`)
is a stable pseudonym for a One ID and your registered client (issuer and
`client_id`). Each app gets a different pseudonym, so sign-in itself does
not link accounts across apps. Shared details such as email can still do so.

- An app's redirect URIs may span several origins (`www.` and `app.`, a
  second domain, a domain move). Every one of them sees the **same** `sub`.
- A direct browser-extension sign-in on your site (the anonymous-credential
  presentation — see any example's *"How the direct extension sign-in
  works"*) yields the **same** `sub` as the OAuth redirect flow: the `sub` is
  the user's pseudonym for your client (`nym_…`), computed by the user's own
  device from its secret and your client, whichever flow carries it.
- Because a page could claim any `client_id`, a direct sign-in request
  carries the IdP's signed **client binding** — your registered redirect-URI
  origins, fetched from `{issuer}/api/oauth/client-binding` with your client
  credentials — and the extension refuses a client on an origin it doesn't
  list.
- Two different apps see different `sub` values for the same user, even on
  the same origin.

### A person can have more than one One ID

Linked devices use the same One ID and share one `sub` at your app.
Creating a separate One ID on a second device produces a new `sub`.
That can lead to duplicate accounts.

- **Key accounts on `sub`** (per OIDC). Never key on email — emails are
  reassignable and, at most providers, spoofable.
- **Offer merge-by-verified-email.** An `email` claim from Ultidem is only
  ever released from a valid proof over the `email` fact — a credential
  Ultidem's email issuer signed after the user proved the address, never a
  holder-self-asserted value — so "new `sub`, same verified email" is a
  trustworthy signal to offer linking the new sign-in to the existing
  account (behind your usual re-auth/confirmation UX). See the verified-email
  section below for what backs it.
- The IdP already warns the user at consent time before minting a second
  `sub` for a verified email your app has seen ("this will create a second
  account — link your devices first?"), so most *accidental* duplicates never
  reach you. The warning is acknowledgeable — a deliberate second account is
  legitimate — which is why offering an account merge is still worth
  having.

There is no global, cross-app identifier to request: the pairwise `sub` is
the only subject the IdP releases.

## Scopes and claims

Standard OIDC scopes map to standard claims:

| Scope | Claims |
|---|---|
| `openid` | `sub` (required for every flow) |
| `profile` | `name`, `given_name`, `family_name`, `middle_name`, `nickname`, `preferred_username`, `picture`, `profile`, `website`, `gender`, `birthdate`, `zoneinfo`, `locale`, `updated_at` |
| `email` | `email` (present only when backed by a valid `email` fact proof) |
| `phone` | `phone_number` (same rule, a `phone` fact — no phone issuer is published yet, so expect it absent) |
| `address` | `address` (structured object) |

Two things to note:

- **Users control their profile.** Profile data comes from the user's own encrypted
  profile, which only their devices can open. Fields the user hasn't filled in are simply
  absent from the token — code defensively (the examples all handle missing
  `given_name`/`family_name`).
- **Claims are a consent-time snapshot.** The userinfo endpoint returns the
  claims the user consented to when they approved the request; it does not look anything up again.
- **Userinfo answers once per access token.** The first call consumes the
  grant; any later call with the same token gets `invalid_token`. Capture the
  claims on that one call.

## The direct extension sign-in, in five steps

Each of the 13 web apps can also sign people in without a redirect: the page
asks the One extension for an anonymous-credential **presentation** and
the server verifies it offline. Presentation wire version `v: 2`:

1. **Client binding.** `GET {issuer}/api/oauth/client-binding` with HTTP
   Basic client credentials returns `{ binding, expiresAt }`, a 24-hour JWS
   the IdP signs listing your redirect-URI origins. Cache it; refresh about an
   hour before `expiresAt`.
2. **Fact catalogue.** `GET https://one.ultidem.com/api/credentials/facts`; rehash
   every definition to its `factId` and drop mismatches. Facts are named by
   that ID on the wire and values by slot (`v1`…). Build entries from names,
   e.g. `facts.entry("age", ["over_18"])` → `{ facts: ["2c9693f0…"],
   disclose: ["v3"] }` (Node), or the sidecar's `POST /entries`.
3. **Mint** `{ v: 2, origin, client: { issuer, id, binding }, nonce,
   credentials }` server-side, store it by nonce (single use, ~5 min) and hand
   it to the page. `identity:core` is implied, never listed; at most 8 entries.
4. **The page relays it** to the extension (`ULTIDEM_CREDENTIAL_PRESENT` →
   `ULTIDEM_CREDENTIAL_PRESENTED`) and posts `{ nonce, presentation }` back.
5. **Take and delete** the stored request by nonce, then verify:
   `verifySignInPresentation({ presentation, request, origin, issuerKeys,
   resolver, nonceAlreadyConsumed: true })` in Node, or the sidecar's `POST /verify { request,
   presentation, origin }`. You get `{ ok: true, sub, credentials, omitted }`
   or `{ ok: false, reason }` with a stable code.

Full detail, every field and every reason code:
[`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md#implementing-the-direct-sign-in).

## Verified email (and phone)

There is no `email_verified` flag anywhere in Ultidem — **assurance is
existence, not a boolean**. When a user proves ownership of an address,
Ultidem's email issuer signs an `email` fact credential into the user's
wallet; an `email` claim reaches your app only when a valid zero-knowledge
proof over that credential backed this exact sign-in:

- **OAuth redirect flow**: the IdP verifies the proof server-side during
  authorization and releases the `email` claim in the id_token/userinfo. If
  no valid proof exists, the claim is simply absent. Your only job is: treat
  the presence of `email` as verified, and its absence as "not shared".
- **Direct extension sign-in**: your server verifies the proof itself
  (offline, `@ultidem/sdk`'s `verifySignInPresentation` or the
  [`verifier-sidecar`](../verifier-sidecar/)) — the disclosed `email` exists
  only as a message inside the credential the proof covers. Your request names
  the fact by the content hash of its published definition, built from the
  name: `facts.entry("email", ["email"], { maxAgeDays: 365 })` in Node, or the
  sidecar's `POST /entries` with `{ "fact": "email", "disclose": ["email"],
  "maxAgeDays": 365 }`. `maxAgeDays` additionally discloses the month the
  address was verified and rejects anything older.

Two things this deliberately does NOT give you:

- A way to see an *unverified* address. A self-asserted email is never
  released to an app.
- A negative signal. "No email" means declined or not held —
  indistinguishable by design — never "the address is fake".

A disclosed address is still a correlator between the sites it is disclosed
to (the scheme protects the binding, not the value). If existence is all you
need, request the `email` fact with `disclose: []` — you learn that a verified
email exists, not which. See
[`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md) for the full
model.

## Verified identity and age: how strong is the evidence?

An app can ask for proven facts with the standard OIDC4IDA `claims` request
parameter (`verified_claims`: `given_name`, `family_name`, `birthdate`,
`nationalities`, `age_over_13/16/18/21`), provided its registration lists them.
Every value comes from a proof the IdP verified at sign-in, and carries an
`assurance_level` (`low < substantial < high`):

- **`high`** — a passport chip with Active Authentication plus a face match and
  liveness, or a mobile driving licence from the phone's wallet (which the
  One app cannot present). `trust_framework`
  `https://ultidem.com/trust-framework/document/v1`.
- **`substantial`** — the One app reads the passport chip, verifies the
  government signature and matches a live face to the signed photo. This
  includes US passports without an anti-copy feature. A successful chip
  anti-copy check also qualifies. Citizenship uses this level.
- **`low`** — a physical driving licence or card checked by the phone using
  the barcode and a live face match to the printed portrait.
  `https://ultidem.com/trust-framework/printed-document/v1`.
- **`low`** — a model on the person’s phone estimates age from a face.
  This facial age estimate is always `low` and supports only `age_over_NN` under
  `https://ultidem.com/trust-framework/age-estimate/v1`.

**Asking for a minimum.** Put `"assurance_level": {"values": [...]}` in the
request's `verification`; the lowest listed wins. No `assurance_level` means
`substantial`, so the default excludes `low` evidence.
`low` is honoured only if the app **also registered**
`verified_claims.assurance_level.low` (the portal's *Accept low-assurance
evidence* checkbox); otherwise it is silently `substantial`. `high` needs no
registration.

**What comes back.** Claims below the minimum are dropped; the rest are grouped
into one `verified_claims` object per `(trust_framework, assurance_level)` (an
array when there are several), and `assurance_level` is always present. **Check
it on every object.** The app's local photo-ID check and local age guess issue
nothing and never reach you.

**Never accept `low` for a legal age or identity obligation** — gate those on
`substantial` or `high` (the default). The full model, including the assurance
bits and a request example, is in
[`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md#strength-of-evidence-what-actually-backs-an-age-or-identity-claim).

## Tokens

- **ID token**: JWT signed with **ML-DSA-87** (`alg: "ML-DSA-87"`, FIPS 204), nothing classical beside it. Verify against the `kty: "AKP"`
  keys at the discovery document's `jwks_uri`: every example here does,
  with `@ultidem/sdk` in Node and through the verifier sidecar's
  `POST /token` elsewhere. Contains the consented claims.
- **Access token**: JWT, also signed with ML-DSA-87; present it as
  `Authorization: Bearer …` to the userinfo endpoint, which answers it
  **once**. Its lifetime is in the token response (`expires_in`).
- **Refresh tokens are not issued.** The provider deliberately keeps no
  credential that outlives the access token. Persist the claims you need at
  sign-in and run your own session; re-run the sign-in flow when you need
  re-verified or updated claims.

## Confidential clients only (matters for SPAs)

The token endpoint requires client authentication (`client_secret_basic` or
`client_secret_post`); it does not support public clients (`none`) and does
not send CORS headers. A browser-only app therefore cannot complete the code
exchange by itself. Do the exchange from your backend and keep the secret
there — the `spa-vanilla-pkce` example shows the minimal version of this
(the "backend-for-frontend" pattern, which is also what OAuth 2.1 recommends
for SPAs generally).

## Verified domain badge

The consent screen shows your app's name. Apps that have verified their
domain (DNS TXT record via the developer portal) are shown as
"✓ Verified domain"; the others show "⚠ Domain not verified". Verify your domain
before going to production — users are told to be suspicious of unverified
apps.

## Local development

- `http://localhost:<port>` redirect URIs are allowed at registration, so all
  examples work on plain HTTP locally.
- The examples honor `ULTIDEM_ISSUER_URI`, so if you run your own IdP instance
  you can point them at it (e.g. `http://localhost:3003`).
