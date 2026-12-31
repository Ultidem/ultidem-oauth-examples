# Conformance suite

All 13 sign-in apps share the tests in `run.mjs`. The runner also requires
confirmation tests for examples with `confirmation: true` in `examples.mjs`.
After each example the runner checks that all required tests ran exactly
once. Missing, duplicated or unexpected tests fail the run. A failed check
counts as an attempt and still fails the run.

## Test environment

- **a stand-in IdP.** It serves discovery, `/authorize` (which approves at
  once), the token endpoint, read-once userinfo, an ML-DSA-87 JWKS, client
  bindings and the credential issuer keys. The token endpoint checks client
  authentication, the redirect URI and the PKCE verifier, and redeems each
  code only once. ID tokens are signed the way `oauth.ultidem.com` signs them
  (`alg: "ML-DSA-87"`). On request it signs a bad one instead.
- **the real verifier sidecar** (`../verifier-sidecar`).
- **headless Chromium** clicks both sign-in buttons.
- **a test holder** from the public SDK's testkit answers the page's
  extension messages. A separate browser context has no extension.

## Required tests

| Test | What every example must do |
| --- | --- |
| `startup.insecure-base-url` | Refuse to run on a plain-http, non-loopback `APP_BASE_URL`. PHP has no startup, so it must answer 500 instead. |
| `startup.secret` | Reject absent and placeholder session secrets wherever configured. |
| `http.secure-cookies` | Issue Secure, HttpOnly, SameSite=Lax cookies behind HTTPS. |
| `catalogue.bounds` | Reject an oversized or stalled fact catalogue, then recover with a valid one. |
| `http.private-files` | Keep source, manifests and environment files private, including a raw traversal path. Check configured host restrictions. |
| `http.bad-posts` | Handle malformed and deeply nested JSON without a server error. Ignore stray cookies and keep serving the home page. |
| `oidc.capacity` | Start 1,056 cookie-less logins before a fresh visitor signs in. |
| `oidc.provider-error` | Show a provider refusal without restarting sign-in or exchanging a code. |
| `oidc.escaped-claims` | Display hostile markup literally without creating an element. |
| `oidc.cookies` | Protect session cookies, rotate any pre-login session ID and keep GET free of logout effects. |
| `oidc.private-logs` | Keep names and email out of browser and server logs. |
| `age.signed-out` | Refuse all four age endpoints without a signed-in session. |
| `age.profile` | Show the [age check](../ACCOUNT-VERIFICATION.md#age-check-on-your-profile), the default and the missing extension guidance. |
| `age.oidc` | Request only the predicate, enforce the saved minimum, label evidence and retain stronger proof. |
| `age.direct` | Verify a real presentation, ignore a changed option, reject replay and keep the strongest valid proof. |
| `age.wrong-sub` | Reject a different One ID on either path without changing the profile. |
| `age.callback` | Reject tampering, stale state and invalid tokens without signing in. |
| `age.expiry` | Drop approval when the signed token expires. |
| `presentation.browser` | Reject a real answer in a different browser without spending the original browser's request. |
| `presentation.json` | Reject text/plain at both endpoints. |
| `presentation.cookies` | Check cookie flags, session renewal and private logs on direct sign-in. |
| `presentation.capacity` | Evict the oldest request after 128 independent mints and continue accepting visitors. |
| `presentation.assurance` | Reject unsolicited assertions. Check age, document fields and citizenship on both paths, including a US passport with a live face match. Check restricted areas and expiry. |
| `home.button` | Show the standard Sign in with One button on `/`. |
| `home.inline` | Offer Redirect (the default) and Inline for that button through the shared `one-signin-inline.js`, with a note that Inline needs a verified domain. Inline opens the app's own sign-in route in a frame on `/`, and a sign-in starts from it. The choice is kept. |
| `oidc.authorize` | Send a code-flow request with S256 PKCE, a state, a nonce, `openid`, and a redirect URI on its own origin. |
| `oidc.sign-in` | Exchange the code (client auth, redirect URI, PKCE verifier), fetch UserInfo and sign the user in. |
| `oidc.claims` | Show the user's email. |
| `oidc.sign-out` | End the session when the user signs out. |
| `oidc.refuse-state` | Refuse a callback whose state does not match, before redeeming the code. |
| `oidc.refuse-signature` | Refuse an ID token whose ML-DSA-87 signature does not verify. |
| `oidc.refuse-unsigned` | Refuse an ID token with `alg: "none"`. |
| `oidc.refuse-audience` | Refuse an ID token issued to another client. |
| `oidc.refuse-issuer` | Refuse an ID token from another issuer. |
| `oidc.refuse-expired` | Refuse an expired ID token. |
| `oidc.userinfo-subject` | Fetch UserInfo and refuse a subject that differs from the verified ID token's `sub`. |
| `oidc.userinfo-empty` | Fetch UserInfo and refuse an empty `sub`. |
| `oidc.userinfo-status` | Refuse a failed UserInfo response even when its claims match. |
| `oidc.refuse-nonce` | Refuse an ID token that carries the wrong nonce. |
| `oidc.refuse-foreign-callback` | Sign no one in when a callback started in one browser is opened in another (login CSRF). |
| `presentation.button` | Clicking “Sign in with the One extension” mints one request. The page sends that exact request to the holder and shows the holder's `sub` and email without page errors. |
| `presentation.no-extension` | Clicking the same button without an extension shows installation or unlock help without minting a request or causing page errors. |
| `presentation.request` | Mint a v2 request from `POST /signin/request` with its client binding, its origin and the email fact. |
| `presentation.verify` | Accept the holder's answer at `POST /signin/verify` and return the holder's `sub` and email. |
| `presentation.replay` | Refuse the same answer the second time. |
| `presentation.declined` | Still sign in a user who declines to share the email, without it. |
| `presentation.refuse-tampered` | Refuse a presentation that was altered after the holder made it. |

## Sign-in without personal details

With `identityOnly: true`, the same tests check the following behaviour.
The provider still sends a name containing HTML, an email and a picture in
the ID token. The test holder still has an email credential.

| Test | What changes for `tor-onion` |
| --- | --- |
| `catalogue.bounds` | Mint empty requests even when the catalogue is oversized or slow. Never fetch it. |
| `oidc.authorize` | Request exactly `openid`. |
| `oidc.sign-in` | Sign in with the verified subject without calling UserInfo. |
| `oidc.userinfo-subject`, `oidc.userinfo-empty`, `oidc.userinfo-status` | Keep the verified session and make zero UserInfo calls even when that endpoint would return a different subject, an empty subject or an error. |
| `oidc.claims`, `oidc.escaped-claims` | Show only `sub`. Omit the hostile name entirely and create no image. |
| `oidc.private-logs`, `presentation.cookies` | Keep all three details out of logs even with claim debugging enabled. |
| `presentation.button` | Show the subject without personal details or an “Email not shared” message. Check the saved profile and browser logs too. |
| `presentation.request` | Request an empty credential list. The identity proof is always required. |
| `presentation.verify` | Return only the verification result and `sub`. |
| `presentation.assurance` | Reject unsolicited approval and reject an identity proof with missing assurance, missing expiry or an expired date. There is no email proof to check. |
| `presentation.declined` | With nothing to decline, a holder with only an identity credential must sign in and receive only the result and `sub`. |

`oidc.refuse-expired` still rejects expired ID tokens for every app.

## Additional tests for `tor-onion`

Each test starts a new sign-in and clicks **Confirm with One**. The runner
checks for fresh state, nonce and S256 PKCE, scope `openid` and `prompt=login`.
It checks that only the original subject survives and the result appears only once.

| Test | What the app must do |
| --- | --- |
| `confirm.same` | Confirm the same One ID, rotate the session ID and show help for a missing extension. |
| `confirm.different` | Explain the mismatch and keep the original account. |
| `confirm.refuse-state` | Reject a wrong state before exchanging the code. |
| `confirm.refuse-nonce` | Reject a wrong nonce after exchanging the code. |
| `confirm.signed-out` | Refuse the callback without a session. Keep signed-out visitors out of `/confirm`. |
| `confirm.provider-error` | Keep the session when the provider returns `access_denied`. |
| `confirm.abandoned` | Ignore an old confirmation callback and complete the new sign-in. |

The three bearer APIs share `node resources.mjs`. See [resource server setup](../resource-server/README.md).
It checks startup, a valid access token, ID token confusion, a foreign audience,
a wrong issuer, expiry, a missing token type, a bad signature, repeated unknown
signing keys, unavailable keys, private files and default logs.

## Running it

Use Node.js 22.13 or later on a POSIX host.
Install the dependencies for each example
you want to test. Run these commands from `conformance/`. Choose one of
the last two commands. The runner starts the sidecar.

```bash
npm install
npx playwright install chromium
npm --prefix ../verifier-sidecar install
node --test completeness.test.mjs lifecycle.test.mjs  # offline runner checks
node --test lifecycle.integration.test.mjs   # requires loopback sockets
node run.mjs python-flask                    # one example
node run.mjs all --build                     # every example, building those that need it
```

The example's language toolchain must be on your PATH. `--verbose` prints
the app's output, and `--headed` shows the browser. Set `CHROME_PATH` to use
a Chromium you already have. Nothing leaves loopback.

How to start each example, its port and its callback path are in
`examples.mjs`. The shared verifier listens on the first selected example's
port plus 10000. Each cold catalogue check starts a fresh verifier on that
example's port plus 20000. Parallel runs must select disjoint sets of examples.

When an example cannot pass a test, fix the example: the suite makes no exceptions.
