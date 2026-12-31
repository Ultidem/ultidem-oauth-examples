# Presentation verifier sidecar

Use the sidecar to verify One ID tokens and direct sign-in presentations
in a Python, Go, Java, PHP, Ruby or .NET app. It runs the
[Node SDK](https://github.com/Ultidem/ultidem-node-sdk) alongside your
server and verifies BBS proofs locally with cached issuer keys.

Your app creates and saves the request, consumes the single-use nonce,
checks the result against its access rules and manages the session.
Keep the sidecar on loopback or a private application network.

```
browser ──presentation──▶ your app (Python/Go/…) ──{request, presentation, origin}──▶ sidecar
                                                ◀────── { ok, sub, credentials } ──────
```

The sidecar caches issuer keys and fact definitions. Treat the connection
as sensitive because presentations and tokens can contain personal data.
Restrict access to trusted callers. Each proof also costs CPU time to verify.

## Facts

What a request asks for (an email, an age threshold, a citizenship, a name
from an identity document) is a **fact**, named on the wire by the content hash
of its definition document, with values named by slot (`v1`…`v16`). The
published definitions live at `https://one.ultidem.com/api/credentials/facts`.
The sidecar fetches them, checks each definition against its ID and drops mismatches.
Choose a trusted source for the list or pin definitions locally. The sidecar
uses them twice: to turn the human names your app asks for into request
entries (`POST /entries`), and as the resolver the SDK verifier needs.

## API

`POST /entries`, build the `credentials` of a request from fact names

```json
{ "entries": [ { "fact": "email", "disclose": ["email"], "maxAgeDays": 365 },
               { "fact": "age", "disclose": ["over_18"] } ] }
```

```json
{ "ok": true, "credentials": [ { "facts": ["22cbe8b8…"], "disclose": ["v1"], "maxAgeDays": 365 },
                               { "facts": ["2c9693f0…"], "disclose": ["v3"] } ] }
{ "ok": false, "reason": "UNKNOWN_FACT", "fact": "shoe_size" }
```

`fact` is a definition's `name`, `disclose` its value names. Each entry's
`facts` lists every published revision of that fact that keeps the requested
values in the same slots, so whichever revision the user holds, the result
reads the same. `identity:core` is implied and never listed. At most 8
entries. These are the same entries the Node examples build in-process with
`facts.entry(...)` (`node-express/ultidem-verify.js`); call it when you build
your sign-in request, or once at startup and keep the result.

For the [profile age check](../ACCOUNT-VERIFICATION.md#age-check-on-your-profile),
send one entry. Set `allowLowAge` from the choice saved with the request.

```json
{"entries":[{"fact":"age","disclose":["over_18"],"allowLowAge":true}]}
```

True combines `age`, `age_low` and `age_estimate` in one row. If a definition
is missing or the slots differ, the sidecar returns `UNKNOWN_FACT`. False
or absent selects just `age`. The app still supplies the nonce and client binding.

`POST /verify`

```json
{ "request": { "v": 2, "origin": "http://localhost:4003",
               "client": { "issuer": "https://oauth.ultidem.com", "id": "cli_…", "binding": "eyJ…" },
               "nonce": "…", "credentials": [ … ] },
  "presentation": { "v": 2, "sub": "nym_…", "ts": 1755900000, "proofs": [ … ] },
  "origin": "http://localhost:4003",
  "now": 1755900010 }
```

- `request` · the RP's **own stored copy** of the request it minted. Never
  take it from the page: its hash is bound into every proof, and the
  verifier recomputes that hash from this copy. `client` is your app's
  client binding: a JWS the IdP signs listing your client's origins, fetched
  with your client credentials from `{issuer}/api/oauth/client-binding`
  (HTTP Basic, like the token endpoint) and cached until shortly before its
  `exp`. Subjects are keyed on the client, and the extension refuses a
  request whose binding does not list the page's origin.
- `presentation` · what the page relayed from the extension, as an object or
  a JSON string.
- `origin` · the RP's canonical origin; must equal `request.origin`.
- `now` · optional unix seconds (tests); defaults to the clock.

Send a JSON object with `Content-Type: application/json`. Malformed input returns 4xx. Verification verdicts use HTTP 200.

```json
{ "ok": true, "sub": "nym_…", "assurance": 1, "email": "a@b.c",
  "credentials": [ { "fact": "22cbe8b8…", "name": "email", "label": "Verified email address",
                     "disclosed": { "email": "a@b.c", "verified_at": 679 }, "exp": 1767225599 } ],
  "omitted": [] }
{ "ok": false, "reason": "INVALID_PROOF" }
```

For age, check the credential’s `name`, `fact`, `disclosed.over_18`,
`assuranceLevel` and `exp`. The top-level `assurance` describes identity.
Keep only the age result in the app session.

Each credential carries its definition's `name` and consent `label`, and its
disclosed values keyed by the definition's value names (`email`, `over_18`,
`given_name`), not the wire's slot names. `email` is a shortcut for the
`email` fact's value, or `null`.

`omitted` lists the requested entries (each as its accept-set of fact IDs)
with **no proof** in the presentation, the user declined them or does not
hold them, indistinguishable by design. That is not a failure, but an RP that
depended on one of those credentials must check this list (or
`credentials`) before granting whatever depended on it.

See the SDK's [wire contract](https://github.com/Ultidem/ultidem-node-sdk/blob/main/docs/credentials-wire-contract.md) for reason codes. The sidecar adds
`ISSUER_KEYS_UNAVAILABLE` and `FACT_DEFINITIONS_UNAVAILABLE` (nothing could
ever be fetched; fails closed), `PRESENTATION_TOO_LARGE` for an oversized
body, rejected unread, `INVALID_REQUEST` for a malformed call, and
`UNKNOWN_FACT` from `/entries`.

`POST /token`

```json
{ "token": "<id_token or access token>", "audience": "<your client_id>", "typ": "JWT",
  "nonce": "<the nonce you sent>" }
```

→ `{ "ok": true, "claims": { … }, "callerMustCheck": [] }` or `{ "ok": false, "reason": "…" }`.

Ultidem signs its tokens with **ML-DSA-87** (`alg: "ML-DSA-87"`, keys
published as `kty: "AKP"` JWKs) and nothing classical beside it,
and most JOSE libraries do not verify ML-DSA yet. The non-Node examples hand
their ID token here from their library's hook. The sidecar checks the
signature against the IdP's JWKS with `@ultidem/sdk` (refetched once on an
unknown `kid`), then `iss` (this sidecar's `ULTIDEM_ISSUER_URI`), `aud`
(when `audience` is given), `exp`/`nbf` (60 s skew) and the header `typ`
(`"JWT"` for an id_token, `"at+jwt"` for a typed access token), and
`nonce` when one is given. Only `token` is required. `typ` defaults to `"JWT"`;
`audience` and `nonce` are not checked when you leave them out, so pass both
for an id_token, or check them yourself. Before accepting a token, complete
every check listed in `callerMustCheck`. For `audience`, verify the token is
intended for your client or resource. For `nonce`, compare the ID token's
nonce with the one stored for this login. Access tokens do not require a
login nonce. Reasons: `TOKEN_ALG_UNSUPPORTED` (any `alg` but
`ML-DSA-87`, ES256 and RS256 included), `TOKEN_KEY_UNKNOWN`,
`TOKEN_SIGNATURE_INVALID`, `TOKEN_ISSUER_MISMATCH`, `TOKEN_AUDIENCE_MISMATCH`,
`TOKEN_EXPIRED`, `TOKEN_NOT_YET_VALID`, `TOKEN_TYPE_MISMATCH`,
`TOKEN_NONCE_MISMATCH`, `TOKEN_MALFORMED`, `JWKS_UNAVAILABLE` (fails closed),
and `INVALID_REQUEST` for a malformed call.

`GET /healthz` → `{ ok, issuer, keys, facts }` (503 while no issuer keys or
fact definitions are loaded).

## Run

Use Node.js 22.13 or later. Set `ULTIDEM_ISSUER_URI` in `.env` to match your app.

```bash
cp .env.example .env   # set the client ID and secret before starting
npm install
node --env-file=.env server.js      # http://127.0.0.1:4100 (loopback by default)
```

Each non-Node sign-in app's `docker-compose.yml` builds this directory as a
`verifier` service and points the app at it with `ULTIDEM_VERIFIER_URL`.

| Variable | Meaning |
|---|---|
| `ULTIDEM_ISSUER_URI` | Where to fetch `/.well-known/ultidem-credential-issuers` (default `https://oauth.ultidem.com`) |
| `PORT` / `HOST` | Listen address (default `4100` / `127.0.0.1`). Loopback is the default because the sidecar has no authentication of its own; each example's `docker-compose.yml` sets `HOST=0.0.0.0` explicitly so the container is reachable on the compose network |
| `ISSUER_KEYS_TTL_SECONDS` | Refresh cadence for the issuer keys (default 600; rotation uses overlapping windows) |
| `ULTIDEM_ISSUER_KEYS_FILE` | Optional local discovery document instead of the fetch (smoke tests, an IdP under development) |
| `ULTIDEM_FACTS_URL` | The published fact definitions (default `https://one.ultidem.com/api/credentials/facts`), refreshed on the issuer-key cadence |
| `ULTIDEM_FACTS_FILE` | Optional local `{ "facts": [{ "factId", "definition" }] }` instead of the fetch: smoke tests, or pinning the facts you ask for. Rehashed the same way |
| `ULTIDEM_JWKS_URI` | Optional: where the IdP's token keys are. Unset: the `jwks_uri` of `${ULTIDEM_ISSUER_URI}/.well-known/openid-configuration`, whose `issuer` must equal `ULTIDEM_ISSUER_URI` |

`npm run smoke` starts the sidecar with test-only issuers and a local fact
catalogue, builds request entries through `/entries`, issues credentials to a
fake holder, and checks that a presentation verifies (email and an age
predicate, by value name), that a declined fact is reported in `omitted`, and
that a wrong origin, an unknown fact and an oversized body are rejected; and
that `/token` verifies an ML-DSA-87 id_token against a local JWKS and refuses
an ES256 one, another audience and an id_token posing as an access token. No
network.

`ultidem-verify.js` is a byte-identical copy of
`node-express/ultidem-verify.js` (the fact catalogue and the verifier); edit
that one and run `bash scripts/check-shared-copies.sh --fix` from the repository root.

## Calling it from your stack

Mint the request yourself. It is plain JSON: `"v": 2`, your canonical
origin, your cached client binding as `client`, a ≥22-char printable-ASCII
nonce, and the `credentials` from `POST /entries`. Store it by nonce with a
short TTL and hand it to the page. When the presentation comes back, **take
and delete** the stored request by nonce first, then POST the three fields
above to `/verify`.

The non-Node examples do exactly that. `python-flask/ultidem_verify.py`
(shared by the three Python examples), `go-stdlib/verify.go`,
`java-spring-boot/…/PresentationController.java`, `php-plain/lib.php`,
`ruby-rails/app/services/ultidem_presentation_verifier.rb` and
`dotnet-aspnetcore/`, each with a small client-binding cache and a call to
`/entries`. The in-process reference is `node-express` (`ultidem-verify.js`,
`PresentationRequestStore.mint` and `ClientBindingCache`).

## End-to-end check (CI)

The conformance suite (`../conformance`) runs every example against this
sidecar, a stand-in IdP and a test holder, so a request shape or token the
verifier no longer accepts fails the build instead of the first real
sign-in.
