# Verifying Ultidem access tokens in your API (resource server)

The sign-in examples cover the login half. This folder covers the other
half: your **backend API** receiving `Authorization: Bearer <access_token>`
from a client and deciding whether to trust it without calling Ultidem on
every request.

Ultidem access tokens are JWTs signed with **ML-DSA-87** (`alg: "ML-DSA-87"`,
FIPS 204), and nothing classical beside it: a token with any other
`alg` is refused. Most JOSE libraries do not verify ML-DSA yet, so each
example verifies with a library that does. Verification is local and fast:

1. Fetch the JWKS once from the discovery document's `jwks_uri`
   (`https://oauth.ultidem.com/api/oauth/jwks`) and cache it.
2. Require `typ: at+jwt` and verify the signature, issuer, expected audience and expiry.
3. Apply your own authorization (scopes, `sub`, etc.).

Each API returns the verified claims from `GET /api/me`. Missing or invalid
tokens return 401. If the API needs signing keys and cannot fetch them,
it returns 503.

| Folder | Stack | Library | Port |
|---|---|---|---|
| [`node/`](node/) | Node 22.13+ | [`@ultidem/sdk`](https://github.com/Ultidem/ultidem-node-sdk) (`/oidc`) | 4014 |
| [`python/`](python/) | Flask | [`pqcrypto`](https://pypi.org/project/pqcrypto/) (`ml_dsa_87`) | 4015 |
| [`go/`](go/) | net/http | [`cloudflare/circl`](https://github.com/cloudflare/circl) (`mldsa87`) | 4016 |

The JWKS entries are `{ "kty": "AKP", "alg": "ML-DSA-87", "pub": <base64url
of the 2,592-byte public key>, "kid", "use": "sig" }`; the signature is pure
ML-DSA-87 (empty context) over `<header>.<payload>`.

In Python, `pqcrypto` 1.x returns `None` when `ml_dsa_87.verify` succeeds.
The API rejects the token if verification raises `InvalidSignatureError` or
`ValueError`.

## Start an API

Choose a language folder and copy its `.env.example` to `.env`. Set
`ULTIDEM_AUDIENCE` to your client ID.
Run `docker compose up --build` in that folder.

To run the Node API without Docker, use Node.js 22.13 or later.
Run these commands in `node/` with the same `.env`.

```bash
npm install
node --env-file=.env server.js
```

## Getting a token to test with

Run the [`../curl-walkthrough`](../curl-walkthrough) with `PRINT_TOKENS=1`.
It prints the full access token after the exchange. Then:

```bash
curl -H "Authorization: Bearer <access_token>" http://localhost:4014/api/me
```

Or use [`../m2m-client-credentials`](../m2m-client-credentials) for a
machine-to-machine token (requires the `client_credentials` grant on your
app).

## No grant to check

A verified, unexpired token is the whole answer: Ultidem keeps no per-user
grant your API could read (the IdP holds nothing but the pseudonymous `sub`), so there is no "has the user disconnected?" call to make. Keep
access tokens short-lived, and when a user leaves your service, handle it
through your own account deletion and the data-rights endpoints. See
[`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md#when-a-user-leaves).

## Required audience

Set `ULTIDEM_AUDIENCE` to the intended client ID in the environment or Compose
`.env`. All three servers refuse startup without it. ID tokens and tokens for
a different client are refused. Unknown key IDs share a 30-second refresh
interval. Apply your API's scope rules after verification.

Run `node conformance/resources.mjs` from the repository root after installing
the three servers' dependencies, building the Go 1.26+ binary with `go build -o api .`
in `resource-server/go`, and installing the conformance dependencies.
