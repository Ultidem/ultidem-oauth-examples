# AGENTS.md

Instructions for AI coding agents (Codex, Cursor, Copilot, Claude Code and
others) working in this repository, or using it to add "Sign in with One" to
another app.

**Adding Sign in with One to someone's app?** Read [`llms.txt`](llms.txt)
first: its "Start here" section is the whole procedure, and the rest is the
provider's facts (endpoints, claims, reason codes, library gotchas). Then
copy from the example for the app's stack. Human docs:
<https://developer.ultidem.com/docs>.

## What this repo is

Each example has a README with its prerequisites and port. Keep the app
code self-contained. Node examples install `@ultidem/sdk` from npm. Other web
stacks run the verifier sidecar alongside the app.

The 13 sign-in apps demonstrate both OpenID Connect and direct sign-in
with the One extension. For a given One ID and client both return the same
`sub`. The command-line walkthrough, machine client and resource servers
cover different parts of the protocol.

`node-express` is the reference example: new behaviour lands there first and
is then ported to every other example.

## Run an example

1. Register an app at <https://developer.ultidem.com> with the example's
   redirect URI (README, "Register an app") and the `authorization_code`
   grant. You get a client ID and secret. An MCP-capable agent can do this
   itself through the portal's MCP server, <https://developer.ultidem.com/mcp>
   (<https://developer.ultidem.com/docs/mcp>).
2. Copy `.env.example` to `.env` in the example directory. Set the client ID
   and secret. Generate any session secret with `openssl rand -hex 32`.
3. Run `docker compose up --build` there. Compose starts the verifier for
   non-Node sign-in apps. See the example README for the URL and native setup.

For native Node examples, run `npm install` in the example directory.
For other sign-in apps, run `npm install` and `node server.js` in
`verifier-sidecar/` in another terminal. Use Node.js 22.13 or later.
Node.js 24 matches CI across all examples, including Next.js 16.

The direct in-page extension sign-in works only where the extension runs:
`*.ultidem.com`, domain-verified origins, and `localhost`/`127.0.0.1`.
For local testing, turn on **Settings → Advanced → Allow localhost pages**
in the One extension, then reload the page. Turn it off when done.
The redirect and QR paths work anywhere.

## Test

**The conformance suite is the test.** `conformance/run.mjs` is one list of
end-to-end tests that every user-facing example must pass, whatever its
language ([`conformance/README.md`](conformance/README.md)). It runs the
example against a stand-in provider that signs ML-DSA-87 tokens (and, on
demand, bad ones: wrong key, `alg: none`, wrong audience, issuer or nonce,
expired), the real verifier sidecar and headless Chromium. The browser
clicks both sign-in buttons and checks direct sign-in with a test holder
and without an extension.

```sh
npm install --prefix verifier-sidecar && npm install --prefix conformance
npm install --prefix node-express
cd conformance && npx playwright install chromium
node run.mjs node-express
```

For another stack, install its dependencies and replace `node-express` in the
runner command with its directory name. Use `all --build` for the full suite.
The example's own toolchain (Python, Java, Go, Ruby, PHP, .NET) must be on
PATH. Quicker checks for the Node copies: `node --check server.js`;
`npm run smoke` in node-express and verifier-sidecar; `npm run build` in
react-spa; `npm run typecheck && npm test` in nextjs-authjs.

## Rules

- **No exceptions in the suite.** A behaviour added to one example gets a
  test in `conformance/` and is ported to all of them. An example that cannot
  pass a test has a bug; fix the example. Per-example differences (port,
  start command, callback path) live only in `conformance/examples.mjs`.
- **Shared copies.** Some helpers are byte-identical copies, so each
  directory stays self-contained. `scripts/check-shared-copies.sh` defines
  the groups; the FIRST path in each group is the source of truth:
  `node-express/ultidem-verify.js` (copied to react-spa, spa-vanilla-pkce,
  tor-onion, verifier-sidecar), `python-flask/ultidem_verify.py` (to
  python-django, python-fastapi), `node-express/public/extension-signin.js`,
  `node-express/public/one-signin.css` and
  `node-express/public/one-signin-inline.js` (to every example). Edit the source,
  then run `bash scripts/check-shared-copies.sh --fix`.
  `one-signin-inline.js` is generated: change
  `scripts/one-signin-inline/entry.js`, run
  `npm install --prefix conformance`, then `bash scripts/build-one-signin-inline.sh`
  and `bash scripts/check-shared-copies.sh --fix`. When the source's API
  changes, update every copy's caller in the same commit.
- **Never weaken a security check to make something pass**: PKCE, state,
  nonce, the ID token's ML-DSA-87 signature, audience, issuer, expiry, and the
  single-use presentation request.
- Each sign-in app refuses to start unless `APP_BASE_URL` is https, or http on
  loopback or a `.onion` address.

## Provider requirements

- **PKCE (`S256`) is mandatory** for every client. Spring needs
  `OAuth2AuthorizationRequestCustomizers.withPkce()`; omniauth needs
  `pkce: true`.
- **ID tokens are ML-DSA-87** (`alg: "ML-DSA-87"`, `kty: "AKP"` keys), with
  no ES256 or RS256. Node verifies with `@ultidem/sdk` (`IdTokenVerifier` in
  `ultidem-verify.js`). The other stacks hand the token to the sidecar's
  `POST /token` from their library's hook (Authlib `parse_id_token`, Spring
  `JwtDecoderFactory`, omniauth `decode_id_token`, .NET `SignatureValidator`).
  `resource-server` shows libraries that verify ML-DSA in-process (circl in
  Go, pqcrypto in Python).
- **The token endpoint is confidential-only, with no CORS.** Single-page apps
  exchange the code through their own backend (spa-vanilla-pkce, react-spa).
- **Python:** Set your own User-Agent; default library ones may be refused.
- No refresh tokens. A returning sign-in may be authentication-only (scope
  `openid`, only `sub`): match on `sub`, merge claims, never overwrite.
- ASP.NET Core: `MapInboundClaims = false`. Java's HttpClient against a local
  http provider: pin HTTP/1.1.
