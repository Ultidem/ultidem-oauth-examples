# Machine-to-machine access with client_credentials

No user, no browser: your service authenticates as **itself** with its
client ID + secret and receives an access token. Use this for backend jobs,
service-to-service calls, and CI tasks.

## Prerequisites

Your app at <https://developer.ultidem.com> must have the
**`client_credentials` grant type** enabled. No redirect URI is needed.

## Run

```bash
cp .env.example .env   # fill in ULTIDEM_CLIENT_ID / ULTIDEM_CLIENT_SECRET
./m2m.sh               # needs bash, curl, jq, openssl
```

The script fetches the token endpoint from discovery, does the grant, and
decodes the access-token claims. Only `sub` is logged by default. Enable `DEBUG_CLAIMS=1` only for local debugging with test data.

`PRINT_TOKENS=1 ./m2m.sh` prints the full
token so you can test it against the [`../resource-server`](../resource-server)
examples:

```bash
curl -H "Authorization: Bearer <access_token>" http://localhost:4014/api/me
```

## The entire exchange

```
POST {token_endpoint}
Authorization: Basic base64(client_id:client_secret)
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials
```

That's it, one request. The response carries `access_token` (ML-DSA-87 JWT),
`token_type`, `expires_in`, and `scope`. There is no ID token and no refresh
token; re-request when it expires.

## Account verification does not apply to M2M

Ultidem's account-verification primitive, the possession proof (see
[`../ACCOUNT-VERIFICATION.md`](../ACCOUNT-VERIFICATION.md)), is about a
**user**: it answers "is the human behind this `sub` really present?" by
asking their device for a fresh presentation. A `client_credentials` token
has no user, its `sub` is the client itself, and there is no browser or
extension in an M2M flow, so it does not apply.

M2M trust comes from the client secret alone: authenticate the token
(signature, issuer, expiry. See
[`../resource-server`](../resource-server)) and authorize by client ID / scope.
