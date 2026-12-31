# Sign in with One over Tor (.onion)

A normal OIDC relying party (Express + [`openid-client`](https://github.com/panva/openid-client))
served as a **Tor v3 hidden service**. Users reach it at an `http://<onion>.onion`
address. You can approve sign-in with the One app on your phone.

Two Ultidem facts make this work:

- **`.onion` redirect URIs are allowed over plain `http`.** The `.onion`
  transport is end-to-end encrypted and authenticated by the address itself, so
  `https` adds nothing (and CA-issued `.onion` certs are rare). Ultidem accepts
  `http` **only** for `.onion` and loopback, everywhere else on the public web a
  redirect URI must be `https`.
- **The `sub` is the user's pseudonym for your app** (its `client_id`). It is
  stable per user and distinct from that user's subject at any other app. Give
  the onion site its own app if its users must not be linkable to your clearnet
  site's.

The stack is two containers: `app` (this RP) and `tor` (a Tor daemon that
publishes the hidden service). The user↔app hop goes over Tor; the app↔Ultidem
hop goes over clearnet, server-to-server.

## Sign in and confirm with your phone

Choose **Sign in with One**. Scan the QR code with the One app on your
phone and approve. On `/profile`, choose **Confirm with One** to approve
again. Neither step needs a browser extension.

One keeps no sign-in session. Each request needs fresh approval.
`/confirm` starts a new code flow with PKCE, state and a nonce. It asks
only for `openid` and sends `prompt=login`. The app verifies the ID token
and compares its `sub` with the one you signed in with. A match confirms
the same One ID and renews the session ID. A different ID, a refusal or
a failed check leaves you signed in as before. Your profile stays the same.

## Optional extension checks

Both buttons need the One extension and Web Crypto. Tor Browser uses
permanent private browsing by default. In that mode, the extension cannot
keep an identity, so using your phone is easier. If the extension can
store an identity in Tor Browser, you can use either button after verifying
your onion address in step 5.

- **Direct extension sign-in** signs you in on the page. The server checks
  a fresh proof tied to this site and its request. The same One ID gives
  this app the same `sub` as signing in with your phone.
- **Possession proof** on the profile checks whether the extension can
  produce a fresh proof for the signed-in `sub`. It does not switch accounts.

**Privacy tip:** use a separate client for your onion site and recognise
returning visitors by `sub`. A name, email or picture could identify someone
across sites. This example asks for none of them. At sign-in it takes only `sub` from
the verified ID token and never calls UserInfo. The extension proves the
same identity with an empty list of requested credentials.

## Run it

You need Docker and (to actually use it) the **Tor Browser**.

### 1. Start the stack to create your `.onion`

```bash
cp .env.example .env
openssl rand -hex 32       # replace SESSION_SECRET in .env with this value before starting
docker compose up --build
```

On the first run Tor generates the hidden-service identity key and address (kept
in the `tor-data` volume, so it's stable across restarts).

### 2. Get your `.onion` address

In another terminal:

```bash
./show-onion.sh
# onion address : abcd…xyz.onion
# APP_BASE_URL  : http://abcd…xyz.onion
# redirect URI  : http://abcd…xyz.onion/callback
```

### 3. Register the app + configure `.env`

At <https://developer.ultidem.com>, create an OIDC application and register the
redirect URI from step 2 (`http://<onion>.onion/callback`). Select only the `openid` scope.
For the [profile age check](../ACCOUNT-VERIFICATION.md#age-check-on-your-profile),
select `verified_claims.age_over_18` and **Accept low-assurance** for the
optional estimate or physical driving licence. The app asks about age
only when you press an age check button.

**Also accept weaker checks: an age estimate or a physical driving licence** is off by default.
A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off.

If your site needs email, enable and request the `email` scope for sign-in
and follow [Account verification](../ACCOUNT-VERIFICATION.md) to request
the email fact from the extension.

Keep the session secret from step 1 and update the following fields in `.env`.

```
ULTIDEM_CLIENT_ID=...           # from the portal
ULTIDEM_CLIENT_SECRET=...       # from the portal
APP_BASE_URL=http://abcd…xyz.onion   # from ./show-onion.sh (no trailing slash)
```

### 4. Restart the app

```bash
docker compose up -d            # picks up the new .env
```

### 5. Prove ownership of your onion address

The extension remembers for a while that an address is unverified, so verify
it before your first visit or, if you already opened the page, wait a while
after verification and reload.

The consent screen shows **✓ Verified onion service** next to your app's name once you prove
you control the `.onion`. You prove it by signing a challenge with the hidden
service's own ed25519 identity key, the same key the `.onion` address is
derived from.

1. In the developer dashboard, add your `.onion` as a domain to verify. It shows
   a challenge string starting with `ultidem-onion-verification-…`.
2. Sign that challenge with your service key, using the bundled signer (stdlib
   Python 3, no deps. It never transmits anything). The key lives in the
   `tor-data` volume; copy it out and run the signer on your machine:

   ```bash
   docker compose cp tor:/var/lib/tor/ultidem-oauth ./onion-key
   python3 onion-sign.py ./onion-key "ultidem-onion-verification-XXXX…"
   rm -rf ./onion-key      # holds your hidden-service SECRET key. Delete it
   ```

   It prints the derived `.onion` address (confirm it matches yours) and a
   base64 signature. (The `tor` container image is minimal and has no Python,
   which is why you run the signer on the host.)
3. Paste the address + signature into the dashboard. Ultidem verifies the
   signature against the public key encoded in the `.onion` address, no CA, no
   DNS, no HTTP fetch.

`onion-sign.py` here is the same signer as <https://developer.ultidem.com/onion-sign.py>, the copy
the dashboard links to; Tor stores the identity key in *expanded*
form, which off-the-shelf ed25519 tools can't sign with, so this self-contained
RFC 8032 signer handles it.

### 6. Open the site and sign in

Open your **`.onion` in Tor Browser**. Click **Sign in with One** and approve
on your phone. On `/profile`, try **Confirm with One**.

The app logs nothing about the people who sign in.

> The app is also bound to `http://127.0.0.1:4017` for local debugging, but you
> can't sign in there: the redirect origin is the `.onion`. Remove the `ports:`
> block in `docker-compose.yml` to serve over Tor only.

## Where the integration lives

- [`server.js`](server.js) · the whole RP: OIDC discovery, `authorization_code`
  + PKCE sign-in, the direct sign-in endpoints (`POST /signin/request`,
  `POST /signin/verify`).
- [`ultidem-verify.js`](ultidem-verify.js) · the presentation-request store
  (single-use nonces), the issuer-key cache, the `verifySignInPresentation`
  call, the canonical-origin rule (`appOriginOf`, called at startup, `http`
  is accepted here precisely because `.onion` is on its allowed list) and the
  presentation-body ceiling (byte-identical to the `node-express` copy).
  `express.json({ limit })` stops reading at that ceiling and raises
  `entity.too.large`; `presentationBodyLimitErrorHandler`, mounted right after
  the parser, turns it into the wire contract's
  `{ verified: false, reason: "PRESENTATION_TOO_LARGE" }` rather than
  Express's generic HTML 413.
- [`docker-compose.yml`](docker-compose.yml) + [`Dockerfile.tor`](Dockerfile.tor)
  + [`tor/torrc`](tor/torrc), the Tor hidden service fronting the app.
- [`show-onion.sh`](show-onion.sh) · prints your `.onion` + the exact redirect
  URI to register.
- [`onion-sign.py`](onion-sign.py) · signs the verified-badge challenge with the
  service key.

## Notes

- **Privacy boundary.** Only the user↔app hop is over Tor. The app reaches
  `oauth.ultidem.com` over clearnet (server-to-server), so the IdP sees your
  *server's* address, never the user's. That's normal for an OIDC RP.
- **Same subject rules as everywhere.** `sub` is the user's pseudonym for
  this app's client. See
  [`../docs/CONCEPTS.md`](../docs/CONCEPTS.md).
- **Registration origin.** The direct sign-in works only on an origin the
  app's client binding lists, i.e. one of its redirect-URI origins, so the
  `http://<onion>/callback` redirect URI is what enables it here. An app may
  list a clearnet origin too, and then both see the same `sub` for a user,
  which links the user's onion and clearnet visits at your server. Keep the
  `.onion` deployment a separate app unless that link is what you want.
