# Account Verification: what a `sub` is, what backs it, and what you can check

> **Presentation wire version `v: 2`.** Requests name facts by the content hash
> of their published definition and carry the IdP's signed client binding.
> `validatePresentationRequest` refuses any other version with
> `UNSUPPORTED_VERSION`, the verifier with `INVALID_REQUEST`. `node-express/`
> is the reference implementation of everything below.

## Age check on your profile

Sign in first. **Age check** asks you to **Check that you are over 18**.
**Check with One** opens OpenID Connect for approval on your phone or in
the extension. **Check with the One extension** asks the extension directly
on this page. Both ask only for the answer to the age question. Signing in
asks no age question.

**Also accept weaker checks: an age estimate or a physical driving licence** is off by default.
A passport scanned in the One app and matched to your face is a strong check. So is a licence in your phone's wallet. They work with this off.

**Over 18** comes with a description of the evidence. **Not proven** means
the proof was too weak or missing. If it was missing, this site cannot tell
why. You can try again with the same One ID. The check never signs anyone
in, switches accounts or updates profile details.

### How the server checks the answer

Register `verified_claims.age_over_18`. Select **Accept low-assurance**
(`verified_claims.assurance_level.low`) to offer the extra option over
OpenID Connect. The server requires a signed-in session on all four routes.
It saves the choice when starting the request and ignores any choice sent
with the answer.

- **GET `/age`** starts a fresh authorization code flow with S256 PKCE,
  state, nonce, `scope=openid` and `prompt=consent`. Only `?allowLowAge=1`
  enables the option. The `claims` parameter below asks for one predicate.
  With the option on, add `"assurance_level":{"values":["low","substantial","high"]}`
  inside `verification`. Consume the matching state once. Verify the signed
  ID token as for sign-in, then return to the profile without fetching
  UserInfo. In a single verified claims group require boolean
  `age_over_18: true` and a sufficient `verification.assurance_level`.
  If there are several groups, use the strongest complete answer.

  ```json
  {"id_token":{"verified_claims":{"verification":{"trust_framework":null},"claims":{"age_over_18":null}}}}
  ```

- **POST `/age/request`** accepts JSON `{"allowLowAge":false}` and returns
  `{"request":…}`. Only boolean true widens the request. Mint one consent
  row disclosing only `over_18` from `age`. With the option on, include
  `age_low` and `age_estimate` in that order in the same row. Save the
  request under a single-use nonce bound to this session.
- **POST `/age/verify`** takes JSON `{nonce, presentation}`. Consume the
  nonce before verification. Verify against the saved request and origin.
  Require the proven fact to belong to that row, `disclosed.over_18` to be
  the number 1 and the credential’s `assuranceLevel` to meet the minimum.
  The [sidecar](verifier-sidecar/README.md#api) resolves the row and
  verifies presentations for apps without the Node SDK.
- **GET `/age/result`** and a completed direct check return
  `{"proof":null}` or `{"proof":{"level":"substantial","exp":1800000000,"evidence":", from a passport or wallet licence"}}`.
  The optional `reason` describes the last attempt. Use `NOT_PROVEN` for
  missing or weak evidence with the option off and `NOT_PROVEN_OPTIONAL`
  when it was on. Use `SUBJECT_NOT_SIGNED_IN_USER` for a different
  One ID, `REQUEST_EXPIRED` for stale state and `NONCE_UNKNOWN_OR_REPLAYED`
  for a spent nonce. The shared `age.js` displays these messages in
  `<one-age></one-age>` and refreshes the result at expiry.

The server supplies the following `evidence` suffixes, including the comma
and space after **Over 18**.

| Evidence | Suffix |
| --- | --- |
| `substantial` or `high` | `, from a passport or wallet licence` |
| Direct `low` from `age_estimate` | `, from an age estimate` |
| Direct `low` from `age` or `age_low` | `, from a less certain document check` |
| OpenID Connect `low` | `, from an estimate or a less certain document check (such as a physical licence)` |

Both paths require the verified `sub` to match the signed-in user.
Accept `substantial` or `high` by default and `low` only for a request
that allowed it. Keep the proof in the server session until the earlier
of the token or credential expiry and ten minutes after verification.
`exp` is in Unix seconds. A weaker or missing answer cannot replace or
extend a stronger unexpired proof. Discard unrelated claims. Never display
or log the age token, presentation, date of birth or other personal details.

## The model in one page

A **direct sign-in is an anonymous-credential presentation.** The user's
device (extension or phone) holds BBS credentials signed by Ultidem issuers:
one identity credential (`identity:core`) plus one credential per **fact** the
user has established, a verified email (`email`), an age threshold (`age`),
a citizenship (`citizen_us`, `citizen_gb`, …), a name and date of birth from an
identity document (`document_identity`), and so on. To sign in at your site it
produces one **zero-knowledge proof per entry your request asked for** (plus
the mandatory identity proof), each freshly randomised and bound to:

- **your canonical origin** · the proof verifies nowhere else;
- **a single-use nonce your server minted** · a replay finds nothing;
- **the exact request** · its digest (SHA-512 ‖ SHA3-512) is folded into every proof, recomputed
  by the verifier from the copy *you* stored, never from anything the page
  sends.

The subject you receive is the user's **pseudonym for your OAuth client**:

```
sub = "nym_" + base64url( H2C("ULTIDEM-NYM-V1" ‖ 0x00 ‖ "client" ‖ 0x00 ‖ issuer ‖ 0x00 ‖ client_id) ^ (s + 1) )
```

where `s` is a secret only the user's devices hold. `sub` is stable for your
client. Each app gets a different pseudonym, so sign-in itself does not link
accounts across apps. Sharing the same email address can still link them. Because the context is the client
(IdP issuer + `client_id`), not an origin:

- **the OAuth redirect flow yields the same `sub`** · the IdP is just another
  verifier of the same kind of presentation, made for your client;
- **every origin your client's redirect URIs name sees the same `sub`**
  (`www.` and `app.`, a second brand, a domain move).

Since any page could *claim* your `client_id`, every request carries a
**client binding**: a JWS the IdP signs listing your client's redirect-URI
origins. The extension verifies it against the IdP's JWKS and refuses to
compute a pseudonym for your client on any origin the binding does not list.

What your app never receives, on any path: `sidc`, any key, any issuer-side
identifier, or any value two relying parties could join records on. Every
byte of proof material is unique to one presentation.

**Assurance is existence, not a boolean.** There is no `email_verified` flag
anywhere in the system. A valid proof over the `email` fact *is* the
verification: the value can only exist as a message Ultidem's email issuer
signed after the user proved the address, and the pseudonym-equality check
makes a credential from another One ID unusable in this sign-in. The same
holds for every fact: a valid `citizen_us` proof disclosing `citizen: 1` IS
the predicate.

**Facts are only ever disclosed as true.** An RP that requests a fact the user
declined, or does not hold, or holds with that predicate unestablished,
simply gets no proof for it; the three cases are indistinguishable by design.
The verifier reports such entries in `omitted`, and an `ok` result is
therefore **not** "everything I asked for was proven": check `omitted` (or
`credentials`) before granting anything that depended on a requested fact.

## Implementing the direct sign-in

Five moving parts, all on your server except step 4. Node backends do every
step in-process with `@ultidem/sdk/credentials` (copy
[`node-express/ultidem-verify.js`](node-express/ultidem-verify.js), which wraps
them); other stacks do steps 1 and 3 and spend the nonce themselves, and call
the [verifier sidecar](#non-node-stacks-the-verifier-sidecar) for step 2 and the
verification in step 5.

### 1. Your client binding (cached, refreshed daily)

```
GET {issuer}/api/oauth/client-binding
Authorization: Basic base64(client_id:client_secret)     ← same creds as the token endpoint

200 { "binding": "<compact JWS>", "expiresAt": 1790000000 }
```

- The binding is `typ: ultidem-client-binding+jwt`, ML-DSA-87, signed with the
  IdP's id_token key; payload `{ iss, sub: <client_id>, origins: [...], iat,
  exp }`. `origins` are your registered redirect-URI origins, so **the origin
  you sign users in on must be one of them** (register `http://localhost:4001/…`
  for local dev).
- It lives **24 hours**. Cache it and refresh about an hour before
  `expiresAt`; if a refresh fails, keep serving the cached one while it has
  more than a minute left, then fail closed. Check that the decoded `iss` is
  the issuer you configured. A mismatch means `ULTIDEM_ISSUER_URI` is wrong.
- Errors: `401 invalid_client` (bad credentials), `400 invalid_client` (the
  client has no https, loopback or `.onion` redirect URI to bind).
- Node: `fetchClientBinding({ issuer, clientId, clientSecret })` →
  `{ binding, expiresAt, origins }`; `ClientBindingCache` in
  `ultidem-verify.js` adds the refresh policy above. When the binding cannot
  be had, the examples answer the page `503 { "error":
  "client_binding_unavailable" }` instead of a request.

### 2. Check and cache the fact catalogue

Facts are named on the wire by the **content hash of their definition document** (256 hex
characters: its SHA-512, then its SHA3-512), and their values by **slot**
(`v1`…`v16`), not by strings like `"age"`. The published definitions are at

```
GET https://one.ultidem.com/api/credentials/facts
→ { "facts": [ { "factId": "2c9693f0…", "definition": { "name": "age", "values": [ … ], … } }, … ] }
```

Use `parseAndAddressFactDefinition` to rehash each definition. Reject
mismatches and build the resolver with `createVerifiedSchemaResolver`.
The hash identifies the exact definition. You still need a trusted source
for the mapping from names to IDs. Refresh the catalogue about every ten
minutes or pin trusted `{ factId, definition }` pairs in configuration.

Then build request entries from human names:

```js
facts.entry("email", ["email"], { maxAgeDays: 365 })
// → { facts: ["22cbe8b8…"], disclose: ["v1"], maxAgeDays: 365 }
facts.entry("age", ["over_18"])
// → { facts: ["2c9693f0…"], disclose: ["v3"] }
```

An entry's `facts` is an **accept-set**: every published revision of that
fact that keeps the requested values in the same slots, so whichever revision
the user holds, the result reads the same. `entry()` returns `null` when no
published definition has that name or those values. Non-Node stacks get the
same entries from the sidecar's `POST /entries`.

Published facts:

| fact `name` | values you can `disclose` | always disclosed | notes |
|---|---|---|---|
| `email` | `email` | none | a verified address; `disclose: []` proves one exists without revealing it |
| `age` | `over_13`, `over_16`, `over_18`, `over_21` (predicates) | `assurance` | document-backed (passport chip, wallet mDL) |
| `age_low` | as `age` | `assurance` | a physical licence or card checked on the phone, always `low` |
| `age_estimate` | as `age` | `estimator` | a facial age estimate, always `low` |
| `document_identity` | `given_name`, `family_name`, `birthdate` | `assurance` | name and date of birth from a passport chip or wallet licence |
| `document_identity_low` | as `document_identity` | `assurance` | same evidence as `age_low`, always `low` |
| `citizen_<cc>` | `citizen` (predicate) | none | one fact per ISO-3166-1 alpha-2 code (`citizen_us`, `citizen_gb`, …); issued for `us`, `gb`, `ca`, `au` and `nz` |

**A published definition is not a promise that anyone can hold it.** A fact can
be proven only if an issuer key lists its ID under `facts` in
`{issuer}/.well-known/ultidem-credential-issuers`; check there before you
depend on one.

Rules for building a request:

- `identity:core` is always proven and **never listed**.
- At most **8 entries**; each is one consent row the user reads.
- A fact may appear **once** per request. `document_identity` is one
  credential, so "name" and "name + date of birth" are alternatives, not two
  entries.
- Ask for **one** threshold per age fact: a 19-year-old cannot disclose an
  unestablished `over_21`, so an entry asking for `over_18` and `over_21`
  gets no proof at all. Ask for the threshold the feature needs.
- `maxAgeDays` (any fact) also discloses `verified_at` · month-granular, and
  makes the verifier reject anything older.
- A disclosed value is still content: an email disclosed to two sites is a
  correlator between them. The scheme protects the *binding* (nothing proves
  the two disclosures came from one person), not the value, ask with
  `disclose: []` when existence is all you need.

### 3. Mint the request (server-side, single use)

```js
import { randomBytes } from "node:crypto";
import { PRESENTATION_VERSION, validatePresentationRequest } from "@ultidem/sdk/credentials";

const request = {
  v: PRESENTATION_VERSION,                         // 2
  origin: "https://yoursite.com",                  // canonicalOrigin(); must be in the binding's origins
  client: { issuer: "https://oauth.ultidem.com",   // the binding's iss
            id: process.env.ULTIDEM_CLIENT_ID,
            binding },                             // step 1
  nonce: randomBytes(32).toString("base64url"),    // ≥22 printable-ASCII chars, single use
  credentials: [ facts.entry("email", ["email"], { maxAgeDays: 365 }) ],   // step 2; [] = identity only
};
const check = validatePresentationRequest(request, facts.resolver);
if (!check.ok) throw new Error(check.reason);      // your bug, never user input
store.set(request.nonce, request, { ttlSeconds: 300 });
// respond { request } to the page
```

The request has exactly these five keys and each entry exactly `facts`,
`disclose` and optionally `maxAgeDays`; anything else is `MALFORMED_REQUEST`.
`validatePresentationRequest` codes: `MALFORMED_REQUEST`,
`UNSUPPORTED_VERSION`, `ORIGIN_NOT_CANONICAL`, `NONCE_INVALID`,
`CLIENT_INVALID`, `CLIENT_BINDING_MISMATCH` (binding for another issuer or
client, or not listing `origin`), `TOO_MANY_PROOFS`, `FACTS_EMPTY`,
`FACT_ID_MALFORMED`, `UNKNOWN_FACT`, `IDENTITY_CORE_NOT_REQUESTABLE`,
`DUPLICATE_FACT`, `UNKNOWN_MESSAGE`, `MESSAGE_NOT_DISCLOSABLE`,
`ACCEPT_SET_DISAGREES`, `MAX_AGE_INVALID`.

### 4. The page relays it to the extension

The page posts the request to the extension and gets a presentation back.
[`node-express/public/extension-signin.js`](node-express/public/extension-signin.js)
is a drop-in copy, or call `requestSignInPresentation({ request })` from
`@ultidem/sdk/identity`, which fails within two seconds if the extension is not
installed and then waits as long as the person takes:

```
window.postMessage { type: "ULTIDEM_CREDENTIAL_PRESENT",   requestId, payload: { request } }
            ←      { type: "ULTIDEM_CREDENTIAL_PRESENTED", requestId, payload: { presentation } }
```

If the page says the One extension did not answer even though it is
installed and unlocked, check when you verified the domain. If the extension
checked the address before verification, it can remember that result for a
while. Once the domain is verified, wait a while and reload the page.

The extension refuses a request whose `origin` is not the page's verified
origin, or whose binding is not signed by the IdP, names another client, or
does not list the page origin, before any consent is shown. The presentation
it returns:

```json
{ "v": 2, "sub": "nym_…", "ts": 1790000000,
  "proofs": [
    { "fact": "identity:core", "kid": "ultidem-identity-2026-09", "disclosed": { "exp": 1790121600, "assurance": 3 }, "proof": "…", "nym": "…" },
    { "fact": "22cbe8b8…",      "kid": "ultidem-email-2026-09",    "disclosed": { "v1": "a@b.c", "verified_at": 680, "exp": 1793404799 }, "proof": "…", "nym": "…" } ] }
```

The page posts `{ nonce, presentation }` to your server. It never verifies
anything; the page is untrusted.

### 5. Spend the nonce, then verify offline

```js
import { fetchCredentialIssuerKeys, verifySignInPresentation } from "@ultidem/sdk/credentials";

const request = store.take(body.nonce);           // take AND delete, first, whatever happens next
if (!request) return { verified: false, reason: "NONCE_UNKNOWN_OR_REPLAYED" };

const result = await verifySignInPresentation({
  nonceAlreadyConsumed: true,                      // store.take above atomically deleted it
  presentation: body.presentation,                 // raw string preferred: the 65,536-byte ceiling applies before parsing
  request,                                         // YOUR stored copy, never the page's
  origin: "https://yoursite.com",
  issuerKeys: (await fetchCredentialIssuerKeys({ issuer })).keys,   // cache ~10 min
  resolver: facts.resolver,                        // step 2
});
if (result.ok) {
  // result.sub  the pseudonym for your client; key your account on it
  // result.credentials  [{ fact, disclosed, exp }]: fact is "identity:core" or a fact ID,
  //                      disclosed is keyed by SLOT (v1…) plus exp / verified_at / assurance
  // result.omitted  [[factId, …], …]: requested accept-sets with NO proof
} else {
  // result.reason  stable code; log it, show the user one generic failure
}
```

Map slots back to value names with `slotDisplayName(definition, slot)`. The
examples' `verifyPresentation` wrapper (and the sidecar) do that for you and
return:

```json
{ "ok": true, "sub": "nym_…", "assurance": 3, "email": "a@b.c",
  "credentials": [ { "fact": "22cbe8b8…", "name": "email", "label": "Verified email address",
                     "disclosed": { "email": "a@b.c", "verified_at": 680 }, "exp": 1793404799 } ],
  "omitted": [] }
```

`assurance` is the identity credential's bitfield (bit 0 device-bound, bit 1
recovery-provisioned, bit 2 linked device), unrelated to the document
`assurance` on `age` / `document_identity`. `email` is a shortcut for the
`email` fact's value, or `null`.

Require the expected fact and disclosed value in `credentials` before granting
access. If `omitted.some((set) => set.includes(factId))` is true, that request
entry went unanswered. A different revision may satisfy an entry, so check
which fact ID the proof actually covers.

The verifier checks, in order: size ceiling (65,536 bytes, before parsing), your
request (`INVALID_REQUEST` if it fails step 3's validation) and the origin,
the presentation shape and version, timestamp within ±300 s, proof-set /
request consistency and disclosure rules, pseudonym equality across all proofs
and against `sub`, then per proof: issuer key published and valid *now* and
listing that fact, expiry on the fact's grid, `verified_at` age, predicate
values, and finally the BBS proof under the presentation header. Any failure
returns `{ ok: false, reason }`. There is no partial success. The verifier can return these reason codes.

`PRESENTATION_TOO_LARGE`, `INVALID_REQUEST`, `ORIGIN_NOT_CANONICAL`,
`MALFORMED_PRESENTATION`, `UNSUPPORTED_VERSION`, `TIMESTAMP_OUT_OF_WINDOW`,
`NONCE_REPLAYED` (missing or conflicting replay options or a failed nonce check),
`PROOF_FACT_NOT_REQUESTED`, `DUPLICATE_PROOF_FACT`, `DUPLICATE_PROOF_SLOT`,
`DISCLOSURE_NOT_REQUESTED`, `IAT_DISCLOSED`, `VERIFIED_AT_UNEXPECTED`,
`EXP_MISSING`, `ASSURANCE_MISSING`, `VERIFIED_AT_MISSING`, `MALFORMED_PROOF`,
`IDENTITY_PROOF_MISSING`, `PSEUDONYM_MISMATCH`, `SUBJECT_MISMATCH`,
`UNKNOWN_ISSUER_KEY`, `ISSUER_NOT_ACCEPTED`, `ISSUER_KEY_NOT_VALID`,
`EXP_OFF_GRID`, `CREDENTIAL_EXPIRED`, `VERIFIED_AT_TOO_OLD`,
`FACT_VALUE_INVALID`, `INVALID_PROOF`.

Issuer keys come from `GET {issuer}/.well-known/ultidem-credential-issuers`
(discovery `v: 2`; each key lists the fact IDs it may sign under `facts`).
Rotation uses overlapping validity windows; keep serving the last good
document through an outage, and fail closed if you never had one. The only
network calls are the cached binding, fact-catalogue and issuer-key fetches needed to populate or refresh those caches.

### Non-Node stacks: the verifier sidecar

The Python, Go, Java, PHP, Ruby and .NET examples run the
[verifier sidecar](verifier-sidecar/). Compose starts it on the app network.
For native runs, use Node.js 22.13 or later (CI uses 24). Run `npm install` and then
`node server.js` in `verifier-sidecar/`. The sidecar listens on
`http://127.0.0.1:4100` by default. It uses the Node SDK
to build request entries and verify presentations. The app fetches and
caches the client binding, saves the request, consumes the nonce once
and manages the session.

```
POST /entries  { "entries": [ { "fact": "email", "disclose": ["email"], "maxAgeDays": 365 } ] }
            →  { "ok": true, "credentials": [ { "facts": ["22cbe8b8…"], "disclose": ["v1"], "maxAgeDays": 365 } ] }
            |  { "ok": false, "reason": "UNKNOWN_FACT", "fact": "shoe_size" }

POST /verify   { "request": <your stored copy>, "presentation": <object or JSON string>,
                 "origin": "https://yoursite.com" }
            →  { "ok": true, "sub", "assurance", "email", "credentials", "omitted" }   (shape above)
            |  { "ok": false, "reason": "INVALID_PROOF" }
```

Always HTTP 200 once the body parses. Besides the SDK's codes, the sidecar
returns `INVALID_REQUEST` for a malformed call (no `origin` string; `entries`
not an array or more than 8; an entry with a non-string `fact`/`disclose` or a
non-integer `maxAgeDays`), `MALFORMED_PRESENTATION` for a body that is not
JSON, `PRESENTATION_TOO_LARGE` for a body over 96 KB (rejected unread),
`UNKNOWN_FACT` from `/entries`, and `ISSUER_KEYS_UNAVAILABLE` /
`FACT_DEFINITIONS_UNAVAILABLE` when nothing could ever be fetched (fails
closed). See [`verifier-sidecar/README.md`](verifier-sidecar/README.md) for
the trust notes; stated plainly: for a non-Node RP, the sidecar **is** the
verifier.

## Strength of evidence: what actually backs an age or identity claim

"A valid proof is the verification" tells you the issuer signed the value. It
does not tell you what the issuer had in front of it, and for age and legal
identity that differs a lot. Every such proof has an OIDC4IDA **assurance
level**, ordered `low < substantial < high`, and the level is a
function of three things you already hold and the holder cannot change:
**(fact name, issuer key, disclosed `assurance` bits)**. Low-assurance evidence uses
separate fact names and signing keys, so a verifier that accepts only the
higher levels cannot accept it by mistake.

| Level | Evidence | Facts | Issuer key |
|---|---|---|---|
| **high** | A passport (ICAO 9303) chip with issuer-verified Active Authentication **and** a face match with liveness; **or** an ISO 18013-5 mobile driving licence from the phone's wallet (issuer-signed, chained to a pinned trust list, device-bound, unexpired). The issuing authority's proofing and the wallet's device binding stand in for a face match. | `age` (`over_13/16/18/21`, always-disclosed `assurance`), `document_identity` (`given_name`, `family_name`, `birthdate`, `assurance`) | `ultidem-document` |
| **substantial** | The One app reads an unexpired passport chip and verifies the government signature. A live face match to the signed photo makes this a strong check, including for US passports without an anti-copy feature. A successful chip anti-copy check also qualifies. | `age`, `document_identity`, `citizen_<cc>` | `ultidem-document` |
| **low** | A physical driving licence or card checked by the phone. The issuer reads the barcode and the phone matches a live face to the printed photo. | `age_low`, `document_identity_low` | `ultidem-document-low` |
| **low** | A model on the person’s phone makes a **facial age estimate** under platform attestation. The estimate must exceed the threshold by a required margin. As an estimate, it is always `low`. It covers age predicates only, never identity. | `age_estimate` (`over_13/16/18/21`, always-disclosed `estimator`) | `ultidem-age` |
| none | The app's photo-of-an-ID check and its local on-device age guess produce **no credential at all**. | none | none |

**Reading a level.** Use `factAssuranceLevel({ factName, issuer, assurance })`
from `@ultidem/sdk/mrtd`: it caps by the fact name first, then reads the bits
(`assuranceLevel`), and returns `none` for anything it does not know. Compare
with `meetsAssuranceLevel(level, minimum)`. Never compare level names as strings. See the [assurance guide](https://github.com/Ultidem/ultidem-node-sdk/blob/main/docs/assurance.md). Bits
0–12 describe a chip check, 13–17 a wallet licence, 18–19
(`EVIDENCE_PRINTED_DOCUMENT`, `PRINTED_BARCODE_DECODED`) a physical licence.
`holderBindingIsAttestedOnly(bits)` tells you whether a chip's face match was
verified by the issuer or only attested by the device. A bit your SDK has no
name for is a newer check. Report it without rejecting the proof. The
document type is never disclosed as such beyond what the level and bits imply.

If your site requires proof that the chip is the original, use
`hasAssuranceBit(proof.disclosed.assurance, "CHIP_AUTH_ACTIVE")` from
`@ultidem/sdk/mrtd` on a verified direct age or document proof. This asks
for issuer-verified Active Authentication in addition to the usual level check.

**The estimate, in detail.** Forced buffers: the shipped model must place the
face at 20+ to assert `over_13`, `over_16` or `over_18`, and 30+ for `over_21`,
so many genuine adults will not get one. `estimator` (e.g.
`fairface-vit-b16@2`) names the model and rule, published in
`@ultidem/sdk/age`. 90-day validity, no `assurance` bits.

### Over OAuth: `verified_claims`

The IdP's OIDC4IDA `verified_claims` supports `given_name`, `family_name`,
`birthdate`, `nationalities` and `age_over_13/16/18/21`. Your client must
register each one (`verified_claims.age_over_18`, …), and each authorization
request asks for them in the `claims` parameter. The `scope` parameter never implies them.

**Ask for a minimum** with `verification.assurance_level` (`value` or
`values`; the lowest level listed wins):

```json
{"id_token": {"verified_claims": {
  "verification": {"trust_framework": null,
                   "assurance_level": {"values": ["low", "substantial", "high"]}},
  "claims": {"age_over_18": null}}}}
```

- **No `assurance_level` means `substantial`.** An unrecognised value is
  ignored, never read as `low`.
- **`low` needs registration too:** the client must have registered
  `verified_claims.assurance_level.low` (the portal's *Accept low-assurance
  evidence* checkbox). Otherwise the request is silently answered at
  `substantial`.
- **`high`** needs no registration; it only narrows. Under `high`,
  `nationalities` is dropped from the request (no citizenship proof reaches it).
- At `low`, `age_over_NN` can be answered by `age`, `age_low` or
  `age_estimate`, and names/`birthdate` by `document_identity` or
  `document_identity_low`. The user proves the **strongest** they hold; you
  learn its level. Citizenship uses `citizen_<cc>` and requires at least
  `substantial`.

The provider applies one minimum across the group. On `/verify`, the server
saves each check’s minimum in the single-use request and enforces it on
return. The option covers age, name and date of birth. An estimate can
prove only age. A physical licence can also prove name and date of birth.
Neither proves citizenship. No level alone guarantees legal compliance.

For a direct document check, put `document_identity` and, if enabled,
`document_identity_low` in one row with identical disclosure slots.
Ask for the two name fields and add `birthdate` only when needed. Results
say “from a passport or wallet licence” or “from a physical licence”.

**What comes back.** Claims below your minimum are dropped. The rest are
grouped into one `verified_claims` object per `(trust_framework,
assurance_level)`, a single object when there is one group, an array when
there are several, and **`assurance_level` is always present**:

```json
"verified_claims": [
  {"verification": {"trust_framework": "https://ultidem.com/trust-framework/document/v1",
                    "assurance_level": "substantial"},
   "claims": {"given_name": "Ada", "family_name": "Lovelace"}},
  {"verification": {"trust_framework": "https://ultidem.com/trust-framework/age-estimate/v1",
                    "assurance_level": "low"},
   "claims": {"age_over_18": true}}
]
```

| Issuer key | `trust_framework` |
|---|---|
| `ultidem-document` | `https://ultidem.com/trust-framework/document/v1` |
| `ultidem-document-low` | `https://ultidem.com/trust-framework/printed-document/v1` |
| `ultidem-age` | `https://ultidem.com/trust-framework/age-estimate/v1` |

**What to do with this:**

- **Never accept `low` for a legal age or identity obligation.** Gate those on
  `substantial` or `high`, which is what you get by not asking for `low` at
  all. Use `low` where a weaker check beats none (soft age gates, community
  trust), or to decide whether to ask for something stronger.
- **Check `assurance_level` (and `trust_framework`) on every
  `verified_claims` object**, rather than trusting that your minimum was
  applied. Require `high` if you need the presenter to be the named person.
- On the direct path, request the facts whose evidence you need: `age` for a
  document-backed age, and read its level with `factAssuranceLevel`. A proof
  over `age_estimate` or `age_low` answers a weaker question, and nothing about
  it can make it an `age` proof. To offer all three, list their published IDs
  in one entry, ordered `age`, `age_low`, `age_estimate`, with the same threshold
  slot. The holder picks the first usable fact. Verify against the stored entry.

## When a user leaves

Ultidem keeps no per-user, per-app grant, so there is no endpoint to poll
for a disconnect. Your app handles session expiry and account deletion.

- **Your session is yours.** Sign-in is a one-time hand-off (there are no
  refresh tokens), so you decide how long a session lives.
- **To check the user is still there, ask for a possession proof** (next
  section). Identity credentials are short-lived and are refreshed from the
  issuer, which consults revocation, so a removed device or a revoked One ID
  cannot produce a fresh presentation for your `sub`.
- **A user who leaves goes through your own account deletion** and the
  data-rights contract: register access and erasure endpoints for your app at
  <https://developer.ultidem.com> (see `/docs/compliance` there). Ultidem does
  not notify you when a user stops using your app.

## Primitive: possession proof (step-up / recovery)

There is no separate ownership endpoint. A **fresh presentation whose `sub`
equals the signed-in one is the possession proof**: every proof in it was
generated moments ago over a nonce you just minted and your origin, and only
a device holding both the user's credentials and the pseudonym secret `s` can
produce it. To step-up:

1. Mint a presentation request exactly as for sign-in (identity-only is
   enough: `credentials: []`, with your client binding as usual).
2. Have the page run the extension handshake and post the presentation back.
3. Verify it offline, then require `result.sub === session.sub`. That match
   is the whole check: there is no grant status to consult as well.

A mismatched `sub` means the person used a *different One ID* (e.g. a
second, never-linked device). Fail closed with one generic message.

## The two sign-in paths, compared

| | OAuth redirect | Direct extension sign-in |
|---|---|---|
| Who verifies | the IdP (it consumes the same kind of presentation, made for your client), then signs an ML-DSA-87 id_token you check against `jwks_uri` | **you**, offline, with `verifySignInPresentation` (or the sidecar) |
| `sub` | the pseudonym for your client | the same pseudonym |
| Claims | consented claims in id_token/userinfo; an `email` claim exists only because a valid `email` fact proof backed it | exactly the disclosed values, straight from the proofs |
| Network during sign-in | the OIDC redirect and code exchange | none (cached client-binding, fact-catalogue and issuer-key fetches aside) |
| Setup | register redirect URIs | the same registration; your sign-in origin must be one of its redirect-URI origins (the client binding lists them) |
| Works without a browser extension | yes (phone / QR) | no, the credentials live in the extension |

Both are first-class. The direct path exists for RPs that want offline
verification and the smallest possible disclosure; the OAuth path exists so
every stock OIDC library works unchanged.

## Gotchas

- **Store your own request; hash nothing the page sends.** The request hash
  inside every proof is only meaningful because the verifier recomputes it
  from the copy you stored at mint time.
- **The client binding expires daily.** Refresh it before `expiresAt`, not on
  failure; a request carrying an expired binding is refused by the extension
  before the user sees anything. Fetch it server-side only. The client
  secret never reaches the page.
- **Don't hardcode fact IDs from a blog post.** Build entries from the
  rehashed catalogue (or pin `{ factId, definition }` pairs you verified
  yourself).
- **Spend the nonce before verifying.** Take-and-delete first; whatever the
  verdict, that nonce is done.
- **`ok` ≠ "all requested credentials proven".** Check `omitted`.
- **Don't probe for negatives.** "Not proven" never means "not true" · a
  declined fact, an unheld fact, and a fact the issuer did not establish are
  indistinguishable, by design. There is no way to ask Ultidem whether a user
  *lacks* a property.
- **`exp` is grid-snapped.** Credential expiries land on shared boundaries
  (weekly for identity, month-end for `email`, year-end for document facts) so they
  don't fingerprint the user. Don't treat a far-future `exp` as staleness,
  an RP needing recency asks for `verified_at` via `maxAgeDays`.
- **Reason codes are stable; users get one generic failure.** Log
  `INVALID_PROOF` vs `CREDENTIAL_EXPIRED` for yourself; don't leak which
  check failed to the page.
