"""Sign in with One — FastAPI + Authlib (Starlette client).

This example demonstrates BOTH ways to sign a user in:

1. OAuth redirect — /login redirects to Ultidem (authorization-code + PKCE
   S256); the user approves with their One extension or phone;
   /callback exchanges the code, the sidecar verifies the ML-DSA-87 ID token, and
/profile displays the claims.
2. Direct browser-extension sign-in — local verification without a redirect.
   In this flow, this server mints a presentation request (a
   single-use nonce, this app's client binding, and the facts it wants to
   see), the extension answers with an anonymous-credential PRESENTATION —
   zero-knowledge proofs bound to this origin and that exact request — and
   the ../verifier-sidecar process checks the proofs with @ultidem/sdk. What
   comes back is the user's pseudonym for this app as `sub` (`nym_…`) plus
   the values the user chose to disclose. A disclosed email can link accounts.

Both paths yield the SAME `sub`: the pseudonym is a function of the user's
secret and this app's OAuth client, whichever flow carries it.
"""

import html
import json
import os
from urllib.parse import urlsplit

import age_check
import ultidem_verify
from authlib.integrations.starlette_client import OAuth
from authlib.integrations.starlette_client.apps import StarletteOAuth2App
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool
from starlette.middleware.sessions import SessionMiddleware

ISSUER = os.environ.get("ULTIDEM_ISSUER_URI", "https://oauth.ultidem.com")
# The provider's origin, for the button's Inline mode (one-signin-inline.js):
# the sign-in page in the frame is obeyed only when it comes from here.
ISSUER_ORIGIN = "{0.scheme}://{0.netloc}".format(urlsplit(ISSUER))
APP_BASE_URL = os.environ.get("APP_BASE_URL", "http://localhost:4009")
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
CLIENT_ID = os.environ.get("ULTIDEM_CLIENT_ID", "")
CLIENT_SECRET = os.environ.get("ULTIDEM_CLIENT_SECRET", "")
# The verifier sidecar (../verifier-sidecar): the Node process that runs
# @ultidem/sdk's verifySignInPresentation for this Python app. Loopback (or
# the compose-internal hostname) only — it is this app's trust root for the
# direct sign-in.
VERIFIER_URL = os.environ.get("ULTIDEM_VERIFIER_URL", "http://127.0.0.1:4100")

# This app's canonical site origin. It must byte-match the page's
# window.location.origin: it must be a client-binding origin, every proof
# is bound to it, and the extension refuses a request for any other origin.
APP_ORIGIN = ultidem_verify.canonical_origin(APP_BASE_URL)

SECRET_KEY = os.environ.get("SESSION_SECRET", "").strip()
if not SECRET_KEY or SECRET_KEY in ("change-me", "dev-only-change-me"):
    raise RuntimeError("Generate SESSION_SECRET with openssl rand -hex 32")

app = FastAPI()
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY, https_only=APP_ORIGIN.startswith("https:"),
)

# Pending presentation requests, keyed by their single-use nonce. Every request
# carries this app's client binding: subjects are keyed on the client, and the
# extension only accepts a client the IdP binds to this origin. The request
# entries come from the sidecar's fact catalogue (POST /entries).
request_store = ultidem_verify.PresentationRequestStore(
    ultidem_verify.ClientBindingCache(ISSUER, CLIENT_ID, CLIENT_SECRET), VERIFIER_URL
)



class SidecarCheckedApp(StarletteOAuth2App):
    """Authlib's client, with the ID token checked by the sidecar: Ultidem
    signs it with ML-DSA-87, which Authlib does not verify."""

    async def parse_id_token(self, token, nonce, claims_options=None, claims_cls=None, leeway=120):
        return await run_in_threadpool(
            lambda: ultidem_verify.id_token_claims(VERIFIER_URL, token, audience=CLIENT_ID, nonce=nonce)
        )


class UltidemOAuth(OAuth):
    oauth2_client_cls = SidecarCheckedApp


oauth = UltidemOAuth()
oauth.register(
    name="ultidem",
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET,
    server_metadata_url=f"{ISSUER}/.well-known/openid-configuration",
    client_kwargs={
        "scope": "openid profile email",
        "code_challenge_method": "S256",  # PKCE (required by Ultidem)
    },
)


def page(body: str) -> HTMLResponse:
    return HTMLResponse(
        '<!doctype html><meta charset="utf-8"><title>One FastAPI example</title>'
        '<link rel="stylesheet" href="/one-signin.css">'
        '<body style="font-family: system-ui; max-width: 40rem; margin: 4rem auto;">'
        f"{body}</body>"
    )


@app.get("/")
async def home(request: Request):
    if request.session.get("user"):
        return RedirectResponse("/profile")
    return page(
        "<h1>One + FastAPI</h1>"
        f'<p data-one-signin issuer="{html.escape(ISSUER_ORIGIN)}"><a class="one-signin" href="/login"><span class="one-signin__mark" aria-hidden="true"></span>Sign in with One</a> (standard OIDC redirect)</p>'
        "<hr>"
        "<h2>Or: sign in directly with the browser extension</h2>"
        "<p>No redirect. This server mints a presentation request with a "
        "single-use nonce; the One extension answers with zero-knowledge "
        "proofs over the credentials it holds, bound to this origin and that "
        "request; the verifier sidecar checks them offline. The <code>sub</code> "
        "is the user's pseudonym for this app — the same one the OAuth flow "
        "yields, and other apps receive different pseudonyms.</p>"
        '<button id="ext-signin">Sign in with the One extension</button>'
        '<p id="ext-status" role="status" aria-live="polite"></p>'
        '<div id="ext-result" aria-live="polite"></div>'
        '<script src="/extension-signin.js"></script>'
        '<script src="/one-signin-inline.js" defer></script>'
    )


@app.get("/login")
async def login(request: Request):
    # Redirect URI must be registered verbatim on your Ultidem app.
    return await oauth.ultidem.authorize_redirect(
        request, f"{APP_BASE_URL}/callback"
    )


@app.get("/callback")
async def callback(request: Request):
    if request.query_params.get("state", "").startswith("age."):
        age = age_check.current(request.session)
        if not age:
            return JSONResponse({}, status_code=401, headers=age_check.NO_STORE)
        pending = age.take(request.query_params, f"{APP_BASE_URL}/callback")
        if pending:
            exchange, nonce, allow_low = pending
            try:
                token = await oauth.ultidem.fetch_access_token(**exchange)
                claims = await oauth.ultidem.parse_id_token(token, nonce)
                age.token(claims, allow_low)
            except Exception:
                age.error("REQUEST_EXPIRED")
        return RedirectResponse("/profile", headers=age_check.NO_STORE)
    if "error" in request.query_params:
        return HTMLResponse("Sign-in declined", status_code=400)
    try:
        # Exchanges the code (validates state + PKCE) and verifies the ID token.
        token = await oauth.ultidem.authorize_access_token(request)
        id_claims = dict(token.get("userinfo") or {})
        metadata = await oauth.ultidem.load_server_metadata()
        response = await oauth.ultidem.get(metadata["userinfo_endpoint"], token=token)
        if not 200 <= response.status_code < 300:
            return HTMLResponse("Invalid UserInfo", status_code=502)
        userinfo = response.json()
    except Exception:
        # Provider and JSON errors can include the response body.
        return HTMLResponse("Sign-in failed", status_code=502)
    sub = userinfo.get("sub") if isinstance(userinfo, dict) else None
    if not isinstance(sub, str) or not sub or sub != id_claims.get("sub"):
        return HTMLResponse("Invalid UserInfo", status_code=502)

    log_ultidem_sign_in(id_claims, userinfo)

    age_check.end(request.session)
    request.session.clear()
    request.session["user"] = {"id_claims": id_claims, "userinfo": userinfo}
    age_check.begin(request.session, sub)
    return RedirectResponse("/profile")


@app.get("/profile")
async def profile(request: Request):
    user = request.session.get("user")
    if not user:
        return RedirectResponse("/")
    userinfo = user["userinfo"]
    email = userinfo.get("email", "")
    oauth_sub = user["id_claims"].get("sub", "")
    # An email claim is only ever released from a valid email-credential proof, so
    # its presence IS the verification; there is no email_verified flag.
    # See ../ACCOUNT-VERIFICATION.md.
    email_html = (
        f"&lt;{html.escape(str(email))}&gt; <span style='color:green'>(verified by credential)</span>"
        if email
        else ""
    )
    return page(
        "<h1>Signed in</h1>"
        f"<p><strong>{html.escape(str(display_name(userinfo)))}</strong> "
        f"{email_html}</p>"
        '<one-age></one-age><script src="/age.js"></script>'
        "<h2>ID token claims</h2>"
        f"<pre>{html.escape(json.dumps(user['id_claims'], indent=2))}</pre>"
        "<h2>Userinfo</h2>"
        f"<pre>{html.escape(json.dumps(userinfo, indent=2))}</pre>"
        "<hr>"
        "<h2>Same subject, no redirect</h2>"
        f"<p>Your OAuth <code>sub</code> is <code>{html.escape(str(oauth_sub))}</code>. Sign in "
        "again with the browser extension directly — a fresh presentation, "
        "verified offline, bound to this request — "
        "and watch the same <code>sub</code> come back. A match is also a live "
        "possession proof: the holder of this pseudonym is present right now "
        "(the step-up / recovery primitive).</p>"
        f'<button id="ext-signin" data-oauth-sub="{html.escape(str(oauth_sub))}">'
        "Prove it's the same subject</button>"
        '<p id="ext-status" role="status" aria-live="polite"></p>'
        '<div id="ext-result" aria-live="polite"></div>'
        '<script src="/extension-signin.js"></script>'
        "<hr>"
        '<form action="/logout" method="post"><button>Log out</button></form>'
    )


@app.post("/logout")
async def logout(request: Request):
    if request.headers.get("content-type", "").startswith("application/json"):
        return JSONResponse({}, status_code=415)
    # Ultidem is sessionless — logout is purely local to this app.
    age_check.end(request.session)
    request.session.clear()
    return RedirectResponse("/", status_code=303)


@app.get("/one-signin.css")
async def one_signin_css():
    # The standard Sign in with One button's stylesheet.
    return FileResponse(os.path.join(STATIC_DIR, "one-signin.css"), media_type="text/css")


@app.get("/extension-signin.js")
async def extension_signin_js():
    return FileResponse(
        os.path.join(STATIC_DIR, "extension-signin.js"),
        media_type="application/javascript",
    )


@app.get("/one-signin-inline.js")
async def one_signin_inline_js():
    # The button's Redirect/Inline switch: @ultidem/sdk/button in one script.
    return FileResponse(
        os.path.join(STATIC_DIR, "one-signin-inline.js"),
        media_type="application/javascript",
    )


@app.get("/age.js")
async def age_js():
    return FileResponse(os.path.join(STATIC_DIR, "age.js"), media_type="application/javascript")


@app.get("/age")
@app.get("/age/result")
@app.post("/age/request")
@app.post("/age/verify")
async def check_age(request: Request):
    age = age_check.current(request.session)
    if not age:
        return JSONResponse({}, status_code=401, headers=age_check.NO_STORE)
    if request.url.path == "/age/result":
        return JSONResponse(age.result(), headers=age_check.NO_STORE)
    if request.url.path == "/age":
        allow_low = request.query_params.get("allowLowAge") == "1"
        auth = await oauth.ultidem.create_authorization_url(
            f"{APP_BASE_URL}/callback", **age_check.authorization_params(allow_low)
        )
        return RedirectResponse(age.start(auth, allow_low), headers=age_check.NO_STORE)

    body = await read_json(request)
    if not isinstance(body, dict):
        return body
    result, status = await run_in_threadpool(
        age_check.direct, age, request.url.path, body, request_store, APP_ORIGIN, VERIFIER_URL
    )
    return JSONResponse(result, status_code=status, headers=age_check.NO_STORE)


# --- Direct sign-in via an anonymous-credential PRESENTATION -----
#
# POST /signin/request mints a v2 presentation request — this site's
# canonical origin, this app's client binding (fetched from the IdP with the
# client credentials, cached), a fresh single-use nonce, and the request
# entries for the facts to ask for (from the sidecar's POST /entries) — and
# remembers it. 503 when the binding or the fact definitions are unavailable.
# POST /signin/verify takes the stored request (consuming the nonce) and hands
# {request, presentation, origin} to the verifier sidecar, which runs
# @ultidem/sdk's verifySignInPresentation. The sidecar call is blocking
# urllib, so it runs in the threadpool.


async def read_json(request):
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        return JSONResponse({}, status_code=400)
    # The wire-contract ceiling, enforced on the bytes actually READ: the
    # Content-Length header is attacker-authored and a chunked body has none,
    # so the stream is what has to be bounded (Go's io.LimitReader).
    # `await request.body()` would buffer the whole thing before measuring it.
    limited = ultidem_verify.LimitedBody()
    try:
        async for chunk in request.stream():
            limited.feed(chunk)
    except ultidem_verify.PresentationTooLarge:
        return JSONResponse({"verified": False, "reason": "PRESENTATION_TOO_LARGE"})
    raw = limited.value()
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        return JSONResponse({}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({}, status_code=400)

    return body


@app.post("/signin/request")
async def signin_request(request: Request):
    body = await read_json(request)
    if not isinstance(body, dict):
        return body
    # Minted SERVER-side and single-use. A page-built request would prove
    # nothing: the point is that this server knows it asked for this sign-in.
    # Blocking urllib (client binding, sidecar /entries): run it in the threadpool.
    try:
        minted = await run_in_threadpool(request_store.mint, APP_ORIGIN, ultidem_verify.SIGN_IN_FACTS)
    except ultidem_verify.SignInUnavailable as exc:
        print(f"presentation request not minted: {exc}", flush=True)
        return JSONResponse({"error": exc.code}, status_code=503)
    request.session["presentation"] = minted["nonce"]
    return JSONResponse({"request": minted})


@app.post("/signin/verify")
async def signin_verify(request: Request):
    body = await read_json(request)
    if not isinstance(body, dict):
        return body

    # Consume first: whatever happens next, this nonce is spent.
    nonce = request.session.get("presentation")
    stored = request_store.take(nonce) if nonce and nonce == body.get("nonce") else None
    if stored is None:
        return JSONResponse({"verified": False, "reason": "NONCE_UNKNOWN_OR_REPLAYED"})

    result = await run_in_threadpool(
        lambda: ultidem_verify.verify_presentation(
            VERIFIER_URL,
            request=stored,
            presentation=body.get("presentation"),
            origin=APP_ORIGIN,
        )
    )
    if not result["ok"]:
        # Stable SDK reason codes — fine to log; keep the user-facing message
        # generic.
        print(f"direct sign-in rejected: {result['reason']}", flush=True)
        return JSONResponse({"verified": False, "reason": result["reason"]})

    # `omitted` lists requested entries the user declined or does not hold —
    # indistinguishable by design. Sign-in never depends on them, but anything
    # that DOES (an email-gated feature, an age gate) must check this list (or
    # `credentials`) before proceeding. `ok` alone is not "everything was
    # proven".

    print("======= Sign in with One, direct (presentation) =======")
    print(f"sub          : {result['sub']}")
    request.session.pop("presentation", None)
    if os.getenv("DEBUG_CLAIMS") == "1":
        print(result["credentials"])

    # This IS a sign-in: an app would mint its session here, keyed on `sub`.
    return JSONResponse(
        {
            "verified": True,
            "sub": result["sub"],
            "email": result["email"],
            "credentials": result["credentials"],
            "omitted": result["omitted"],
        }
    )


def display_name(claims: dict) -> str:
    """The `name` claim is optional — compose it from given/family when absent."""
    if claims.get("name"):
        return claims["name"]
    composed = " ".join(
        part for part in (claims.get("given_name"), claims.get("family_name")) if part
    )
    return composed or "(no name shared)"


def log_ultidem_sign_in(id_claims: dict, userinfo: dict) -> None:
    def show(value):
        return "".join(c for c in str(value) if c.isprintable()) if value is not None else "(not shared)"

    print("================ Sign in with One ================")
    print(f"sub          : {show(id_claims.get('sub'))}")
    if os.getenv("DEBUG_CLAIMS") != "1":
        return
    print(f"name         : {show(display_name(userinfo))}")
    print(f"given_name   : {show(userinfo.get('given_name'))}")
    print(f"family_name  : {show(userinfo.get('family_name'))}")
    # An email claim is only ever released from a valid email-credential proof, so
    # its presence is the verification; there is no email_verified flag.
    print(f"email        : {show(userinfo.get('email'))}")
    print("--- full ID token claims ---")
    print(json.dumps(dict(id_claims), indent=2))
    print("--- userinfo response ---")
    print(json.dumps(dict(userinfo), indent=2))
    print("=================================================", flush=True)


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "4009"))
    print(f"Sign in with One FastAPI example: {APP_BASE_URL}")
    print(f"Registered redirect URI must be: {APP_BASE_URL}/callback")
    print(f"Presentation verifier sidecar: {VERIFIER_URL}")
    uvicorn.run(app, host="0.0.0.0", port=port)
