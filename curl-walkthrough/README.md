# Sign in with One using the raw protocol (curl + jq)

No OAuth library, no web framework, just the HTTP requests, one at a time.
This is the fastest way to understand exactly what happens during an Ultidem
sign-in, and the best reference to hand an AI assistant when integrating a
language this repo doesn't cover yet.

## The exchange, in full

1. **Discovery** · `GET {issuer}/.well-known/openid-configuration` returns
   every endpoint URL. Never hardcode endpoints; read them from here.

2. **PKCE, state and nonce** · generate a random `code_verifier` (43–128 url-safe
   chars) and derive `code_challenge = base64url(sha256(code_verifier))`.
   Generate and save independent random values for `state` and `nonce`.

3. **Authorization request** · send the user's browser to:

   ```
   {authorization_endpoint}
     ?response_type=code
     &client_id=...
     &redirect_uri=http://localhost:4007/callback   (registered verbatim)
     &scope=openid+profile+email
     &state=...
     &nonce=...
     &code_challenge=...
     &code_challenge_method=S256
   ```

   The user approves with a fresh anonymous-credential proof from their One
   browser extension (or phone via QR). There is no Ultidem password or
   session.
   The browser is redirected to `redirect_uri?code=...&state=...`.
   **Verify `state` matches before using the code.**

4. **Token exchange** · `POST {token_endpoint}` with HTTP Basic auth
   (`client_id:client_secret`) and form body:

   ```
   grant_type=authorization_code&code=...&redirect_uri=...&code_verifier=...
   ```

   Returns `access_token`, `id_token` (ML-DSA-87 JWT), `expires_in`, `scope`.
   No refresh token is ever issued. Keep your own session and re-run the
   flow when you need fresh claims.

5. **ID token** · the JWT payload carries the consented claims
   (`sub`, `name`, `given_name`, `family_name`, `email`, …).
   Before using the claims, the script sends the token, your client ID as
   `audience` and the saved `nonce` to the [verifier sidecar](../verifier-sidecar/)
   at `POST /token`. The sidecar verifies the ML-DSA-87 signature against the
   JWKS and checks the issuer, audience, expiry and nonce.
   An `email` claim is only ever released from a valid proof over the
   `email` fact that the user's device presented to the IdP, so its presence
   IS the verification. There is no `email_verified` flag. `sub` is the
   user's pseudonym for your app (`nym_…`), keyed on the IdP issuer and your
   `client_id`, the same on every origin your redirect URIs name. See [`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md).

6. **Userinfo** · `GET {userinfo_endpoint}` with
   `Authorization: Bearer {access_token}` returns the same consent-time claim
   snapshot, once: a second call with that token gets `invalid_token`.

7. **JWKS** · `GET {jwks_uri}` returns the provider's public keys for
   ID-token verification.

## After sign-in

That is the whole protocol: there is no further server-to-server read. In
particular there is no grant to poll. Ultidem keeps nothing per user but the
pseudonymous `sub`, so it cannot tell you when a user stops using your app.
Your session is yours; see
[`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md#when-a-user-leaves).
(The direct extension sign-in, an anonymous-credential presentation,
verified offline, needs a browser + the extension and so isn't available in
this headless walkthrough; see any user-facing example, e.g.
[`../node-express`](../node-express).)

## Run it

For a native run, start the [verifier sidecar](../verifier-sidecar/) in
another terminal with Node.js 22.13 or later. Use the same issuer as the app.

```bash
cd ../verifier-sidecar
npm install
node server.js
```

The script uses `ULTIDEM_VERIFIER_URL` to reach it (default `http://127.0.0.1:4100`).

Register an OIDC app at <https://developer.ultidem.com> with redirect URI
`http://localhost:4007/callback`, scopes `openid profile email` and grant
type `authorization_code`. Nothing needs to listen on port 4007.
Run the script from `curl-walkthrough/` and paste the browser URL when prompted.

```bash
cp .env.example .env   # fill in ULTIDEM_CLIENT_ID / ULTIDEM_CLIENT_SECRET
./walkthrough.sh       # needs bash, curl, jq, openssl
```

For Docker, fill in `.env` first. The walkthrough container needs a
sidecar on its network. From `curl-walkthrough/`, run the following for
the default issuer. Paste the redirect URL when prompted.

```bash
docker build -t one-verifier ../verifier-sidecar
docker network create one-walkthrough
docker run -d --rm --network one-walkthrough --name verifier -e HOST=0.0.0.0 one-verifier
docker build -t one-walkthrough .
docker run --rm -it --network one-walkthrough --env-file .env -e ULTIDEM_VERIFIER_URL=http://verifier:4100 one-walkthrough
docker stop verifier
docker network rm one-walkthrough
```

Only `sub` is logged by default. Enable `DEBUG_CLAIMS=1` only for local debugging with test data. The debug output includes this claim summary.

```
sub          : nym_…
name         : Ada Lovelace
given_name   : Ada
family_name  : Lovelace
email        : ada@example.com
```

See [`../docs/CONCEPTS.md`](../docs/CONCEPTS.md) for pairwise (client-keyed) subjects,
email-verification semantics, refresh tokens, and the rest.
