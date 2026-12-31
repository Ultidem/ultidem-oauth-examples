<p align="center">
  <a href="https://one.ultidem.com"><img src=".github/assets/banner.png" alt="Sign in with One in any stack: Node.js, Next.js, React, Flask, Django, FastAPI, Spring Boot, Go, Rails, PHP, .NET and Tor." width="100%"></a>
</p>

<h1 align="center">Sign in with One: OpenID Connect examples for passwordless, post-quantum login</h1>

<p align="center">
  <a href="https://one.ultidem.com"><img alt="Sign in with One" src="https://img.shields.io/badge/Sign_in_with-One-6937f5?style=for-the-badge&labelColor=1c1630"></a>
  <a href="https://one.ultidem.com/encryption"><img alt="ID tokens: ML-DSA-87" src="https://img.shields.io/badge/ID_tokens-ML--DSA--87-744dfe?style=for-the-badge&labelColor=1c1630"></a>
  <a href="https://developer.ultidem.com/docs/oauth"><img alt="OpenID Connect with PKCE" src="https://img.shields.io/badge/OpenID_Connect-PKCE_·_nonce-8a5cf6?style=for-the-badge&labelColor=1c1630"></a>
  <a href="conformance/"><img alt="13 apps, one test suite" src="https://img.shields.io/badge/13_apps-one_test_suite-a43fd6?style=for-the-badge&labelColor=1c1630"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-bf2ab9?style=for-the-badge&labelColor=1c1630"></a>
</p>

<p align="center">Runnable apps that add <b>Sign in with One</b> to your product over standard OpenID Connect, with ID tokens signed by the post-quantum ML-DSA-87 algorithm. Node.js, Next.js, React, Python, Java, Go, Ruby, PHP and .NET, plus API, machine-to-machine and Tor examples. Choose your stack and follow its README.</p>

<p align="center">
  <a href="https://developer.ultidem.com"><b>Register your app</b></a> &nbsp;·&nbsp; <a href="https://developer.ultidem.com/docs/oauth"><b>OAuth guide</b></a> &nbsp;·&nbsp; <a href="https://one.ultidem.com/get"><b>Get One</b></a> &nbsp;·&nbsp; <a href="https://one.ultidem.com/how-it-works"><b>How One works</b></a>
</p>

<p align="center"><sub>Using an AI assistant? Point it at <a href="llms.txt"><code>llms.txt</code></a> (what to do, in order) and <a href="AGENTS.md"><code>AGENTS.md</code></a> (working in this repo).</sub></p>

<br>

## What is One?

[One](https://one.ultidem.com) is a digital identity that belongs to the person who uses it. Sign-in is passwordless. One creates and keeps post-quantum keys on the person’s own devices. Each app gets a different pseudonym. Sharing an email address can still link accounts across apps.

People choose which facts to share. For example, they can prove they’re over 18 without giving your app a copy of their passport.

[Get One for Chrome, Firefox and Android](https://one.ultidem.com/get).

Use your stack’s OpenID Connect (OIDC) library for the authorization code
flow with PKCE and a nonce. The Node examples verify the ID token’s
ML-DSA-87 signature with [`@ultidem/sdk`](https://github.com/Ultidem/ultidem-node-sdk).
The other web apps call the [verifier sidecar](verifier-sidecar/).

## Install the SDK

In a Node.js app, run `npm install @ultidem/sdk`. Follow the [redirect guide](https://github.com/Ultidem/ultidem-node-sdk/blob/main/docs/oidc.md) or [direct sign-in guide](https://github.com/Ultidem/ultidem-node-sdk/blob/main/docs/direct-sign-in.md).

The Node.js examples list [`@ultidem/sdk` on npm](https://www.npmjs.com/package/@ultidem/sdk)
as a dependency. Run `npm install` in the example directory with Node.js 22.13 or later.
For Next.js, use Node.js 22.x from 22.13 onward, 24.x or 26+ to match Vitest.
Docker builds install the package automatically.

## How Sign in with One works

<p align="center"><img src=".github/assets/how-it-works.png" alt="Your app redirects to oauth.ultidem.com with PKCE and a nonce; the provider asks One for a proof and the person approves without a password; your app exchanges the code for an ML-DSA-87 ID token and verifies it." width="100%"></p>

## Examples

| Folder | Stack | Library | Flow | Port |
|---|---|---|---|---|
| [`node-express`](node-express/) | Node 22.13+ with Express | [`openid-client`](https://github.com/panva/openid-client) | code + PKCE, confidential client | 4001 |
| [`nextjs-authjs`](nextjs-authjs/) | Next.js 16 (App Router) | [Auth.js / NextAuth v5](https://authjs.dev) | code + PKCE, confidential client | 4002 |
| [`python-flask`](python-flask/) | Python 3 + Flask | [Authlib](https://docs.authlib.org) | code + PKCE, confidential client | 4003 |
| [`java-spring-boot`](java-spring-boot/) | Java 21 + Spring Boot 4.2 | Spring Security 7 OAuth2 Client | code + PKCE, confidential client | 4004 |
| [`go-stdlib`](go-stdlib/) | Go 1.26+ (net/http) | [`coreos/go-oidc`](https://github.com/coreos/go-oidc) + `x/oauth2` | code + PKCE, confidential client | 4005 |
| [`spa-vanilla-pkce`](spa-vanilla-pkce/) | Vanilla browser JS | none (hand-rolled PKCE) + tiny token relay | code + PKCE, browser-driven | 4006 |
| [`curl-walkthrough`](curl-walkthrough/) | Bash + curl + jq | none | the raw wire protocol, step by step | 4007 |
| [`python-django`](python-django/) | Django (no DB) | [Authlib](https://docs.authlib.org) | code + PKCE, confidential client | 4008 |
| [`python-fastapi`](python-fastapi/) | FastAPI | [Authlib](https://docs.authlib.org) | code + PKCE, confidential client | 4009 |
| [`ruby-rails`](ruby-rails/) | Ruby 3.4 + Rails 8.1 | [`omniauth_openid_connect`](https://github.com/omniauth/omniauth_openid_connect) | code + PKCE, confidential client | 4010 |
| [`php-plain`](php-plain/) | Plain PHP 8.4 | [`league/oauth2-client`](https://github.com/thephpleague/oauth2-client) + the verifier sidecar | code + PKCE, confidential client | 4011 |
| [`dotnet-aspnetcore`](dotnet-aspnetcore/) | ASP.NET Core 10 minimal API | built-in OpenIdConnect handler | code + PKCE, confidential client | 4012 |
| [`react-spa`](react-spa/) | React (Vite 8) | none (PKCE hook) + tiny token relay | code + PKCE, browser-driven | 4013 |
| [`resource-server`](resource-server/) | Node / Flask / Go APIs | `@ultidem/sdk` / `pqcrypto` / `circl` | verify Bearer access tokens | 4014–4016 |
| [`m2m-client-credentials`](m2m-client-credentials/) | Bash + curl | none | client_credentials (no user) | none |
| [`tor-onion`](tor-onion/) | Node 22.13+ with Express, behind Tor | [`openid-client`](https://github.com/panva/openid-client) | code + PKCE, served as a `.onion` hidden service | Tor |
| [`verifier-sidecar`](verifier-sidecar/) | Node 22.13+ | [`@ultidem/sdk`](https://github.com/Ultidem/ultidem-node-sdk) | the presentation verifier the non-Node examples call | 4100 |

The sign-in apps take you from a **Sign in with One** button through an
OpenID Connect redirect to a profile page. The page shows the claims you
shared. The Tor example shows only `sub`. An `email` claim is only ever released
after the person proves control of that address. There is no separate
`email_verified` flag (see
[`ACCOUNT-VERIFICATION.md`](ACCOUNT-VERIFICATION.md)).

**The sign-in apps share an end-to-end test suite.** One conformance suite
([`conformance/`](conformance/)) runs each of the 13 sign-in apps in CI, whatever
its language. Headless Chromium clicks both sign-in buttons. A stand-in
provider signs ML-DSA-87 tokens for redirects. The suite checks direct
sign-in with a test holder and checks the help shown without an extension.
Each example must accept a good sign-in and reject a forged state, a token
signed by the wrong key or with `alg: none`, a token for another client or
issuer, an expired token, a wrong nonce, a sign-in link opened in another
browser, and a replayed or altered presentation.

### Two sign-in paths, one subject

You can also sign in directly on the app’s page with the One extension.

1. Your server saves a request containing the site origin, a single-use
   nonce, the facts it needs and a signed **client binding**. The binding
   lists the origins registered for your client.
2. The extension checks the binding and asks what to share. It returns a
   presentation with an identity proof and proofs for the selected facts.
   Each proof covers the origin, nonce and exact request.
3. Your server consumes the saved request once and verifies the proofs
   locally. The Node examples use `@ultidem/sdk` directly. For other languages,
   the [verifier sidecar](verifier-sidecar/) runs the SDK alongside your app.
   Verification uses cached issuer keys. Fetching or refreshing keys,
   definitions and the client binding requires network access.

Both paths give the same `sub` for the same One ID and registered client,
including across that client’s redirect origins. Try **Prove it's the same
subject** after signing in. A fresh, verified presentation with a matching
`sub` shows that the holder can still prove control of that One ID.

Facts are named on the wire by the content hash of their published
definition (`https://one.ultidem.com/api/credentials/facts`, rehashed on load)
and their values by slot, so a request entry looks like
`{ "facts": ["2c9693f0…"], "disclose": ["v3"] }`. Use the helpers to build it.
Node examples call `facts.entry("age", ["over_18"])`, the others ask the
sidecar (`POST /entries` with `{ "entries": [{ "fact": "age", "disclose": ["over_18"] }] }`),
and the verifier hands results back keyed by name. A yes/no condition is only ever
disclosed as **true**: declined, not held, and not established are
indistinguishable to the RP, and the verifier reports requested-but-unproven
entries in `omitted` (check it before granting anything that depended on
one). The `/verify` page of `node-express` asks for age thresholds,
citizenships (`citizen_us`, `citizen_gb`, …) and a legal name this way.

### Redirect or inline

Choose **Redirect** (the default) to open One’s sign-in page or **Inline**
to show it in a frame on the app’s page. Both use OpenID Connect and send
the authorization code to your registered callback.

> **Inline works only on a verified domain, on the callback's own origin.**
> One's sign-in page lets itself be shown inside another site only when the
> page with the button has the same origin (scheme, host and port) as one of
> the app's redirect URIs, and that exact host is verified for the app at
> [developer.ultidem.com](https://developer.ultidem.com) (verifying
> `example.com` does not cover `www.example.com`). On `localhost`, or anywhere
> else, the button opens the sign-in page instead after a moment. Small
> screens and touch devices always use Redirect. Details:
> [developer.ultidem.com/docs/sign-in-button#inline](https://developer.ultidem.com/docs/sign-in-button#inline).

The switch and both transitions are one script, `one-signin-inline.js`
(`@ultidem/sdk/button` bundled by `scripts/build-one-signin-inline.sh`), the
same in every example. The button is a plain link to the app's own sign-in
route, so it works without JavaScript too.

### Check that the same person is signing in

For account recovery or a sensitive action, select **Prove it's the same
subject**. The app asks for a fresh proof tied to its origin and a single-use
nonce. It checks that the returned `sub` matches the signed-in session.
This shows that the user still controls the same One ID for your app.

Your app decides when sessions expire. Ultidem issues no refresh tokens
and keeps no per-user grant you can poll for a disconnect. Use your own
account deletion process and the data rights endpoints you register in
the [developer portal](https://developer.ultidem.com/docs/compliance).
See [When a user leaves](ACCOUNT-VERIFICATION.md#when-a-user-leaves).

## 1. Register an app (one per example)

1. Go to <https://developer.ultidem.com> and sign in with One
   (extension or phone).
2. Create an OIDC application **per example you want to run**, registering
   that example's redirect URI:
   - `http://localhost:4001/callback` (node-express)
   - `http://localhost:4002/api/auth/callback/ultidem` (nextjs-authjs)
   - `http://localhost:4003/callback` (python-flask)
   - `http://localhost:4004/login/oauth2/code/ultidem` (java-spring-boot)
   - `http://localhost:4005/callback` (go-stdlib)
   - `http://localhost:4006/callback` (spa-vanilla-pkce)
   - `http://localhost:4007/callback` (curl-walkthrough)
   - `http://localhost:4008/callback` (python-django)
   - `http://localhost:4009/callback` (python-fastapi)
   - `http://localhost:4010/auth/ultidem/callback` (ruby-rails)
   - `http://localhost:4011/login.php` (php-plain)
   - `http://localhost:4012/callback` (dotnet-aspnetcore)
   - `http://localhost:4013/callback` (react-spa)
   - `http://<your-onion>.onion/callback` (tor-onion, where the `.onion` is minted on
     first run; see its README. Ultidem allows `http` for `.onion` and loopback.)

   The `resource-server` and `m2m-client-credentials` examples need no
   redirect URI (m2m needs the `client_credentials` grant enabled instead).

   **Why one app per example:** your users' `sub` is their pseudonym for
   the app (its `client_id`), the same over an OAuth sign-in and a direct
   extension sign-in, on every origin its redirect URIs name. One app per
   example keeps each example's users separate. An app may list several
   origins (such as `www.` and `app.`, or local dev alongside production) and they
   all share one `sub` per user.
3. Select the `authorization_code` grant type. For `tor-onion`, select only
   `openid` because a name, email or picture could identify a visitor.
   The other sign-in examples request `openid profile email`.
   If your onion site needs email, add the `email` scope in the portal and
   the sign-in request and follow [Account verification](ACCOUNT-VERIFICATION.md)
   for direct sign-in.
   The direct extension sign-in needs no extra grant. It never touches the
   token endpoint.
4. Copy the **client ID** and **client secret**.

## 2. Run an example

Use the variables listed in your example’s `.env.example`.

| Variable | Meaning |
|---|---|
| `ULTIDEM_ISSUER_URI` | The IdP issuer. Default: `https://oauth.ultidem.com` |
| `ULTIDEM_CLIENT_ID` | Your app's client ID from the developer portal |
| `ULTIDEM_CLIENT_SECRET` | Your app's client secret |
| `SESSION_SECRET` | For apps that require a session signing key, replace the placeholder in `.env` with a fresh key from `openssl rand -hex 32`. Auth.js uses `AUTH_SECRET`. |
| `ULTIDEM_AUDIENCE` | Required client ID for the three resource servers |
| `APP_BASE_URL` | The origin bound to direct sign-in proofs. Use a registered redirect URI origin such as `http://localhost:4001`. HTTP is allowed only on loopback and `.onion`. Apps reject other HTTP origins at startup. PHP checks on the first request. |
| `ULTIDEM_VERIFIER_URL` | Address of the [verification sidecar](verifier-sidecar/) for non-Node apps. Compose sets it automatically. For curl, start the sidecar separately. |

> **Before trying direct sign-in on `localhost` or `127.0.0.1`**, open the One
> extension, turn on **Settings → Advanced → Allow localhost pages**, then
> reload the example page. This setting is off by default. Turn it off when done.
> The extension also runs on `*.ultidem.com` and origins verified by DNS or
> onion key. OAuth redirects and QR sign-in work without this setting.

To run Express with Docker, start from the repository root.

```bash
cd node-express
cp .env.example .env       # set client credentials and generate the session secret
docker compose up --build
# open http://localhost:4001
```

For non-Node sign-in apps, Compose builds and starts `verifier-sidecar`.
For a native run, start it in a separate terminal from the repository root.
Leave it running at `http://127.0.0.1:4100` and follow the app's README.

```bash
cd verifier-sidecar
npm install
node server.js
```

## Check age after sign-in

Each profile offers an [age check](ACCOUNT-VERIFICATION.md#age-check-on-your-profile).
**Also accept weaker checks: an age estimate or a physical driving licence** is off by default.
A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off.

On the Express [verification page](node-express/README.md), a physical licence
can also prove name and date of birth. Citizenship needs a passport scanned in the One app and matched to your face.

## What you get back

After an OpenID Connect sign-in, the Express server logs only the subject by default
(`sub`), the pseudonym for this app. The default output looks like this.

```
================ Sign in with One ================
sub          : nym_…
```

With `DEBUG_CLAIMS=1`, `node-express` also logs the shared name and email fields,
the full ID token claims and the UserInfo response. For direct sign-in it
logs the verified credentials. Use this only with test data. Other stacks
format their output differently.

Notes worth reading before production use are in
[`docs/CONCEPTS.md`](docs/CONCEPTS.md) and cover pairwise pseudonyms, what backs a
verified email, read-once userinfo, token lifetimes, and how the
extension/QR sign-in actually works.

## Provider facts (for humans and AIs)

- Discovery: `https://oauth.ultidem.com/.well-known/openid-configuration`
- Userinfo answers **once** per access token (the first call consumes the
  grant; a repeat gets `invalid_token`): capture the claims on that call
- Flows: `authorization_code` (+ PKCE `S256`) and `client_credentials`.
  Sign-in without a redirect is the **direct extension presentation**,
  demonstrated in every user-facing example. It is verified by the RP
  offline and never touches the token endpoint. No refresh tokens.
  Your app manages its own session.
- Returning sign-ins may be **authentication-only**: scope collapses to
  `openid` and the token carries only `sub`. Match by `sub`, merge claims,
  never overwrite (see [Returning sign-ins](docs/CONCEPTS.md#returning-sign-ins-are-authentication-only-read-this))
- ID token signing: `ML-DSA-87` (FIPS 204; `kty: "AKP"` keys at the
  discovery-listed `jwks_uri`) and nothing classical beside it. Most JOSE
  libraries do not verify it yet: the Node examples use `@ultidem/sdk`, the
  others ask the [verifier sidecar](verifier-sidecar/) (`POST /token`)
- Subjects: **pairwise per client**. `sub = "nym_…"` is the user's
  pseudonym for your app (IdP issuer + `client_id`), the same on every origin
  its redirect URIs name, stable for each One ID.
  Linked devices share a One ID. Creating a separate One ID gives the app a different `sub`. See
  [Pairwise subjects](docs/CONCEPTS.md#pairwise-subjects-sub) for the
  duplicate-account guidance
- Credential issuer keys (for the direct sign-in's offline verification):
  `https://oauth.ultidem.com/.well-known/ultidem-credential-issuers`
- Client binding (direct sign-in requests, HTTP Basic client credentials,
  24 h): `https://oauth.ultidem.com/api/oauth/client-binding`
- Fact catalogue (direct sign-in request entries):
  `https://one.ultidem.com/api/credentials/facts`
- Token endpoint auth: `client_secret_basic` or `client_secret_post`.
  Only **confidential clients** can exchange codes. Browser apps must proxy the
  code-for-token exchange through their backend (see `spa-vanilla-pkce`)
- Scopes: `openid`, `profile`, `email`, `phone`, `address`
- Verified identity/age: OIDC4IDA `verified_claims` via the `claims`
  parameter, each object carrying an `assurance_level` (`low` <
  `substantial` < `high`). By default only `substantial` or better is
  released; `low` evidence (a physical licence, a facial age estimate) needs
  both a request for it and the `verified_claims.assurance_level.low`
  registration. Never accept `low` for a legal age obligation, and check
  `assurance_level` on every object. See
  [strength of evidence](ACCOUNT-VERIFICATION.md#strength-of-evidence-what-actually-backs-an-age-or-identity-claim)

A machine-oriented summary lives in [`llms.txt`](llms.txt). Point your AI
coding assistant at it.

## About Ultidem

[Ultidem](https://ultidem.com) is a new kind of identity company: identity that
belongs to the person, protected by post-quantum cryptography and built to
last. Its product is [One](https://one.ultidem.com).

- Developer portal and docs: <https://developer.ultidem.com>
- Get One: <https://one.ultidem.com/get>
- The SDK: <https://github.com/Ultidem/ultidem-node-sdk>

## License

MIT. Copy anything here into your own app.

---

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/ultidem-logo-dark.svg">
    <img src=".github/assets/ultidem-logo.svg" alt="Ultidem" height="34">
  </picture>
</p>

<p align="center">
  <b>Identity that belongs to the person, protected by post-quantum cryptography.</b><br>
  <a href="https://one.ultidem.com">One</a> &nbsp;·&nbsp;
  <a href="https://one.ultidem.com/get">Get One</a> &nbsp;·&nbsp;
  <a href="https://developer.ultidem.com">Developers</a> &nbsp;·&nbsp;
  <a href="https://ultidem.com">Ultidem</a>
</p>
