"""Sign in with One — Flask + Authlib.

This example demonstrates BOTH ways to sign a user in:

1. OAuth redirect — /login redirects to Ultidem (authorization-code + PKCE
   S256); the user approves with their One browser extension (or phone
   via QR); Ultidem redirects back to /callback; Authlib exchanges the code,
   the verifier sidecar checks the ML-DSA-87 ID token against the provider
   JWKS, and we log the subject.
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
from authlib.integrations.flask_client import OAuth
from authlib.integrations.flask_client.apps import FlaskOAuth2App
from flask import Flask, jsonify, redirect, request, send_from_directory, session, url_for

ISSUER = os.environ.get("ULTIDEM_ISSUER_URI", "https://oauth.ultidem.com")
# The provider's origin, for the button's Inline mode (one-signin-inline.js):
# the sign-in page in the frame is obeyed only when it comes from here.
ISSUER_ORIGIN = "{0.scheme}://{0.netloc}".format(urlsplit(ISSUER))
APP_BASE_URL = os.environ.get("APP_BASE_URL", "http://localhost:4003")
PORT = int(os.environ.get("PORT", "4003"))
CLIENT_ID = os.environ["ULTIDEM_CLIENT_ID"]
CLIENT_SECRET = os.environ["ULTIDEM_CLIENT_SECRET"]
# The verifier sidecar (../verifier-sidecar): the Node process that runs
# @ultidem/sdk's verifySignInPresentation for this Python app. Loopback (or
# the compose-internal hostname) only — it is this app's trust root for the
# direct sign-in.
VERIFIER_URL = os.environ.get("ULTIDEM_VERIFIER_URL", "http://127.0.0.1:4100")

# This app's canonical site origin. It must byte-match the page's
# window.location.origin: it must be a client-binding origin, every proof
# is bound to it, and the extension refuses a request for any other origin.
APP_ORIGIN = ultidem_verify.canonical_origin(APP_BASE_URL)

app = Flask(__name__)
app.secret_key = os.environ.get("SESSION_SECRET", "").strip()
if not app.secret_key or app.secret_key in ("change-me", "dev-only-change-me"):
    raise RuntimeError("Generate SESSION_SECRET with openssl rand -hex 32")
app.config.update(SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=APP_ORIGIN.startswith("https:"))

# Pending presentation requests, keyed by their single-use nonce. Every request
# carries this app's client binding: subjects are keyed on the client, and the
# extension only accepts a client the IdP binds to this origin. The request
# entries come from the sidecar's fact catalogue (POST /entries).
request_store = ultidem_verify.PresentationRequestStore(
    ultidem_verify.ClientBindingCache(ISSUER, CLIENT_ID, CLIENT_SECRET), VERIFIER_URL
)



class SidecarCheckedApp(FlaskOAuth2App):
    """Authlib's client, with the ID token checked by the sidecar: Ultidem
    signs it with ML-DSA-87, which Authlib does not verify."""

    def parse_id_token(self, token, nonce, claims_options=None, claims_cls=None, leeway=120):
        return ultidem_verify.id_token_claims(VERIFIER_URL, token, audience=CLIENT_ID, nonce=nonce)


class UltidemOAuth(OAuth):
    oauth2_client_cls = SidecarCheckedApp


oauth = UltidemOAuth(app)
oauth.register(
    name="ultidem",
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET,
    server_metadata_url=f"{ISSUER}/.well-known/openid-configuration",
    client_kwargs={"scope": "openid profile email", "code_challenge_method": "S256"},
)


def page(body: str) -> str:
    return (
        "<!doctype html><meta charset='utf-8'><title>One Flask example</title>"
        '<link rel="stylesheet" href="/one-signin.css">'
        "<body style='font-family: system-ui; max-width: 40rem; margin: 4rem auto;'>"
        f"{body}</body>"
    )


@app.route("/")
def home():
    if session.get("user"):
        return redirect(url_for("profile"))
    return page(
        "<h1>One + Flask</h1>"
        f'<p data-one-signin issuer="{html.escape(ISSUER_ORIGIN)}"><a class="one-signin" href="/login"><span class="one-signin__mark" aria-hidden="true"></span>Sign in with One</a></p>'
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


@app.route("/login")
def login():
    # Redirect URI must be registered verbatim on your Ultidem app.
    return oauth.ultidem.authorize_redirect(f"{APP_BASE_URL}/callback")


@app.route("/callback")
def callback():
    if request.args.get("state", "").startswith("age."):
        age = age_check.current(session)
        if not age:
            return "", 401, age_check.NO_STORE
        age_check.callback(age, oauth.ultidem, request.args, f"{APP_BASE_URL}/callback")
        return redirect("/profile")
    if "error" in request.args:
        return "Sign-in declined", 400
    try:
        # Exchanges the code (validates state + PKCE) and verifies the ID token.
        token = oauth.ultidem.authorize_access_token()
        id_claims = token.get("userinfo") or {}  # ID-token claims, verified by the sidecar
        metadata = oauth.ultidem.load_server_metadata()
        response = oauth.ultidem.get(metadata["userinfo_endpoint"], token=token)
        if not 200 <= response.status_code < 300:
            return "Invalid UserInfo", 502
        userinfo = response.json()
    except Exception:
        # Provider and JSON errors can include the response body.
        return "Sign-in failed", 502
    sub = userinfo.get("sub") if isinstance(userinfo, dict) else None
    if not isinstance(sub, str) or not sub or sub != id_claims.get("sub"):
        return "Invalid UserInfo", 502

    log_ultidem_sign_in(id_claims, userinfo)

    age_check.end(session)
    session.clear()
    session["user"] = {"id_claims": dict(id_claims), "userinfo": dict(userinfo)}
    age_check.begin(session, sub)
    return redirect(url_for("profile"))


@app.route("/profile")
def profile():
    user = session.get("user")
    if not user:
        return redirect(url_for("home"))
    userinfo = user["userinfo"]
    name = display_name(userinfo)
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
        f"<p><strong>{html.escape(str(name))}</strong> {email_html}</p>"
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
def logout():
    if request.headers.get("content-type", "").startswith("application/json"):
        return jsonify(error="invalid_request"), 415
    # Ultidem is sessionless — logout is purely local to this app.
    age_check.end(session)
    session.clear()
    return redirect(url_for("home"))


@app.route("/one-signin.css")
def one_signin_css():
    # The standard Sign in with One button's stylesheet.
    return send_from_directory(app.static_folder, "one-signin.css", mimetype="text/css")


@app.route("/extension-signin.js")
def extension_signin_js():
    # Served explicitly at the root path the page <script> tag expects,
    # regardless of Flask's default /static/ URL prefix.
    return send_from_directory(
        app.static_folder, "extension-signin.js", mimetype="application/javascript"
    )


@app.route("/one-signin-inline.js")
def one_signin_inline_js():
    # The button's Redirect/Inline switch: @ultidem/sdk/button in one script.
    return send_from_directory(
        app.static_folder, "one-signin-inline.js", mimetype="application/javascript"
    )


@app.get("/age.js")
def age_js():
    return send_from_directory(app.static_folder, "age.js")


@app.get("/age")
@app.get("/age/result")
@app.post("/age/request")
@app.post("/age/verify")
def check_age():
    age = age_check.current(session)
    if not age:
        return "", 401, age_check.NO_STORE
    if request.path == "/age/result":
        return jsonify(age.result()), 200, age_check.NO_STORE
    if request.path == "/age":
        allow_low = request.args.get("allowLowAge") == "1"
        auth = oauth.ultidem.create_authorization_url(
            f"{APP_BASE_URL}/callback", **age_check.authorization_params(allow_low)
        )
        return redirect(age.start(auth, allow_low)), age_check.NO_STORE

    body = read_json(request)
    if not isinstance(body, dict):
        return body
    result, status = age_check.direct(age, request.path, body, request_store, APP_ORIGIN, VERIFIER_URL)
    return jsonify(result), status, age_check.NO_STORE


# --- Direct sign-in via an anonymous-credential PRESENTATION -----
#
# POST /signin/request mints a v2 presentation request — this site's
# canonical origin, this app's client binding (fetched from the IdP with the
# client credentials, cached), a fresh single-use nonce, and the request
# entries for the facts to ask for (from the sidecar's POST /entries) — and
# remembers it. 503 when the binding or the fact definitions are unavailable.
# The extension shows the user one consent row per requested credential, then
# generates one zero-knowledge proof per credential (plus the mandatory
# identity proof), each bound to the origin, the nonce and the request hash.
#
# POST /signin/verify takes the stored request (consuming the nonce) and hands
# {request, presentation, origin} to the verifier sidecar, which runs
# @ultidem/sdk's verifySignInPresentation. What comes back is this app's
# pseudonym `sub` and the disclosed values (credentials named by fact, values
# by value name) — a shared email can link accounts.


def read_json(request):
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        return jsonify(error="invalid_request"), 400
    # The wire-contract ceiling, enforced on the bytes actually READ: the
    # Content-Length header is attacker-authored and a chunked body has none,
    # so the stream is what has to be bounded (Go's io.LimitReader).
    try:
        raw = ultidem_verify.read_limited(request.stream)
    except ultidem_verify.PresentationTooLarge:
        return jsonify({"verified": False, "reason": "PRESENTATION_TOO_LARGE"})
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        return jsonify(error="invalid_request"), 400
    if not isinstance(body, dict):
        return jsonify(error="invalid_request"), 400

    return body


@app.route("/signin/request", methods=["POST"])
def signin_request():
    body = read_json(request)
    if not isinstance(body, dict):
        return body
    # Minted SERVER-side and single-use. A page-built request would prove
    # nothing: the point is that this server knows it asked for this sign-in.
    try:
        minted = request_store.mint(APP_ORIGIN, ultidem_verify.SIGN_IN_FACTS)
    except ultidem_verify.SignInUnavailable as exc:
        print(f"presentation request not minted: {exc}", flush=True)
        return jsonify({"error": exc.code}), 503
    session["presentation"] = minted["nonce"]
    return jsonify({"request": minted})


@app.route("/signin/verify", methods=["POST"])
def signin_verify():
    body = read_json(request)
    if not isinstance(body, dict):
        return body

    # Consume first: whatever happens next, this nonce is spent.
    nonce = session.get("presentation")
    stored = request_store.take(nonce) if nonce and nonce == body.get("nonce") else None
    if stored is None:
        return jsonify({"verified": False, "reason": "NONCE_UNKNOWN_OR_REPLAYED"})

    result = ultidem_verify.verify_presentation(
        VERIFIER_URL,
        request=stored,
        presentation=body.get("presentation"),
        origin=APP_ORIGIN,
    )
    if not result["ok"]:
        # Stable SDK reason codes — fine to log; keep the user-facing message
        # generic.
        print(f"direct sign-in rejected: {result['reason']}", flush=True)
        return jsonify({"verified": False, "reason": result["reason"]})

    # `omitted` lists requested entries the user declined or does not hold —
    # indistinguishable by design. Sign-in never depends on them, but anything
    # that DOES (an email-gated feature, an age gate) must check this list (or
    # `credentials`) before proceeding. `ok` alone is not "everything was
    # proven".

    print("======= Sign in with One, direct (presentation) =======")
    print(f"sub          : {result['sub']}")
    session.pop("presentation", None)
    if os.getenv("DEBUG_CLAIMS") == "1":
        print(result["credentials"])

    # This IS a sign-in: an app would mint its session here, keyed on `sub`.
    return jsonify(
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
    print(f"Sign in with One Flask example: {APP_BASE_URL}")
    print(f"Registered redirect URI must be: {APP_BASE_URL}/callback")
    print(f"Presentation verifier sidecar: {VERIFIER_URL}")
    app.run(host="0.0.0.0", port=PORT)
