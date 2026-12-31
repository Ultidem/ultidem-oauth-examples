"""Sign in with One — Django + Authlib.

Same flow as the Flask example: /login redirects to Ultidem (code + PKCE
S256), the user approves with their One extension or phone, /callback
exchanges the code, the sidecar verifies the ML-DSA-87 ID token, and
/profile displays the claims.

This module also demonstrates a SECOND sign-in path: direct browser-extension
sign-in — no redirect, with local proof verification during sign-in. This server mints a
presentation request (a single-use nonce, this app's client binding, and the
facts it wants to see), the extension answers with an anonymous-credential
PRESENTATION — zero-knowledge proofs bound to this origin and that exact
request — and the ../verifier-sidecar process checks the proofs with
@ultidem/sdk. What comes back is the user's pseudonym for this app as `sub`
(`nym_…`) plus the values the user chose to disclose. A disclosed email can link accounts. See `static/extension-signin.js` for the browser-side handshake.
"""

import html
import os
import json
from urllib.parse import urlsplit

from authlib.integrations.django_client import OAuth
from authlib.integrations.django_client.apps import DjangoOAuth2App
from django.conf import settings
from django.http import HttpResponse, JsonResponse
from django.shortcuts import redirect
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from . import age_check, ultidem_verify



class SidecarCheckedApp(DjangoOAuth2App):
    """Authlib's client, with the ID token checked by the sidecar: Ultidem
    signs it with ML-DSA-87, which Authlib does not verify."""

    def parse_id_token(self, token, nonce, claims_options=None, claims_cls=None, leeway=120):
        return ultidem_verify.id_token_claims(
            settings.ULTIDEM_VERIFIER_URL, token, audience=settings.ULTIDEM_CLIENT_ID, nonce=nonce
        )


class UltidemOAuth(OAuth):
    oauth2_client_cls = SidecarCheckedApp


oauth = UltidemOAuth()
oauth.register(
    name="ultidem",
    server_metadata_url=(
        f"{settings.ULTIDEM_ISSUER_URI}/.well-known/openid-configuration"
    ),
    client_kwargs={
        "scope": "openid profile email",
        "code_challenge_method": "S256",  # PKCE (required by Ultidem)
    },
)

# This app's canonical site origin. It must byte-match the page's
# window.location.origin: it must be a client-binding origin, every proof
# is bound to it, and the extension refuses a request for any other origin.
APP_ORIGIN = ultidem_verify.canonical_origin(settings.APP_BASE_URL)

# Pending presentation requests, keyed by their single-use nonce. Every request
# carries this app's client binding: subjects are keyed on the client, and the
# extension only accepts a client the IdP binds to this origin. The request
# entries come from the sidecar's fact catalogue (POST /entries).
request_store = ultidem_verify.PresentationRequestStore(
    ultidem_verify.ClientBindingCache(
        settings.ULTIDEM_ISSUER_URI, settings.ULTIDEM_CLIENT_ID, settings.ULTIDEM_CLIENT_SECRET
    ),
    settings.ULTIDEM_VERIFIER_URL,
)


def page(body: str) -> HttpResponse:
    return HttpResponse(
        '<!doctype html><meta charset="utf-8"><title>One Django example</title>'
        '<link rel="stylesheet" href="/one-signin.css">'
        '<body style="font-family: system-ui; max-width: 40rem; margin: 4rem auto;">'
        f"{body}</body>"
    )


def _issuer_origin():
    # The provider's origin, for the button's Inline mode (one-signin-inline.js):
    # the sign-in page in the frame is obeyed only when it comes from here.
    return "{0.scheme}://{0.netloc}".format(urlsplit(settings.ULTIDEM_ISSUER_URI))


def home(request):
    if request.session.get("user"):
        return redirect("/profile")
    return page(
        "<h1>One + Django</h1>"
        f'<p data-one-signin issuer="{html.escape(_issuer_origin())}"><a class="one-signin" href="/login"><span class="one-signin__mark" aria-hidden="true"></span>Sign in with One</a></p>'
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


def login(request):
    # Redirect URI must be registered verbatim on your Ultidem app.
    return oauth.ultidem.authorize_redirect(
        request, f"{settings.APP_BASE_URL}/callback"
    )


def callback(request):
    if request.GET.get("state", "").startswith("age."):
        age = age_check.current(request.session)
        if not age:
            return HttpResponse(status=401, headers=age_check.NO_STORE)
        age_check.callback(age, oauth.ultidem, request.GET, f"{settings.APP_BASE_URL}/callback")
        return redirect("/profile")
    if "error" in request.GET:
        return HttpResponse("Sign-in declined", status=400)
    try:
        # Exchanges the code (validates state + PKCE) and verifies the ID token.
        token = oauth.ultidem.authorize_access_token(request)
        id_claims = dict(token.get("userinfo") or {})
        metadata = oauth.ultidem.load_server_metadata()
        response = oauth.ultidem.get(metadata["userinfo_endpoint"], token=token)
        if not 200 <= response.status_code < 300:
            return HttpResponse("Invalid UserInfo", status=502)
        userinfo = response.json()
    except Exception:
        # Provider and JSON errors can include the response body.
        return HttpResponse("Sign-in failed", status=502)
    sub = userinfo.get("sub") if isinstance(userinfo, dict) else None
    if not isinstance(sub, str) or not sub or sub != id_claims.get("sub"):
        return HttpResponse("Invalid UserInfo", status=502)

    log_ultidem_sign_in(id_claims, userinfo)

    age_check.end(request.session)
    request.session.flush()
    request.session["user"] = {"id_claims": id_claims, "userinfo": userinfo}
    age_check.begin(request.session, sub)
    return redirect("/profile")


def profile(request):
    user = request.session.get("user")
    if not user:
        return redirect("/")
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
        f"<p><strong>{html.escape(str(display_name(userinfo)))}</strong> {email_html}</p>"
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


@require_POST
def logout(request):
    if request.headers.get("content-type", "").startswith("application/json"):
        return JsonResponse({}, status=415)
    # Ultidem is sessionless — logout is purely local to this app.
    age_check.end(request.session)
    request.session.flush()
    return redirect("/")


@require_GET
def age_start(request):
    age = age_check.current(request.session)
    if not age:
        return HttpResponse(status=401, headers=age_check.NO_STORE)
    allow_low = request.GET.get("allowLowAge") == "1"
    auth = oauth.ultidem.create_authorization_url(
        f"{settings.APP_BASE_URL}/callback", **age_check.authorization_params(allow_low)
    )
    response = redirect(age.start(auth, allow_low))
    response["Cache-Control"] = "no-store"
    return response


@require_GET
def age_result(request):
    age = age_check.current(request.session)
    if not age:
        return HttpResponse(status=401, headers=age_check.NO_STORE)
    return JsonResponse(age.result(), headers=age_check.NO_STORE)


@csrf_exempt
@require_POST
def age_direct(request):
    age = age_check.current(request.session)
    if not age:
        return HttpResponse(status=401, headers=age_check.NO_STORE)
    body = read_json(request)
    if not isinstance(body, dict):
        return body
    result, status = age_check.direct(
        age, request.path, body, request_store, APP_ORIGIN, settings.ULTIDEM_VERIFIER_URL
    )
    return JsonResponse(result, status=status, headers=age_check.NO_STORE)


# --- Direct sign-in via an anonymous-credential PRESENTATION -----
#
# POST /signin/request mints a v2 presentation request — this site's
# canonical origin, this app's client binding (fetched from the IdP with the
# client credentials, cached), a fresh single-use nonce, and the request
# entries for the facts to ask for (from the sidecar's POST /entries) — and
# remembers it. 503 when the binding or the fact definitions are unavailable.
# POST /signin/verify takes the stored request (consuming the nonce) and hands
# {request, presentation, origin} to the verifier sidecar, which runs
# @ultidem/sdk's verifySignInPresentation.
#
# Require JSON and bind the nonce to this browser session.


def read_json(request):
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        return JsonResponse({}, status=400)
    # The wire-contract ceiling, enforced on the bytes actually READ: the
    # Content-Length header is attacker-authored and a chunked body has none,
    # so the stream is what has to be bounded (Go's io.LimitReader). Reading
    # `request.body` here would buffer the whole thing before measuring it.
    try:
        raw = ultidem_verify.read_limited(request)
    except ultidem_verify.PresentationTooLarge:
        return JsonResponse({"verified": False, "reason": "PRESENTATION_TOO_LARGE"})
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        return JsonResponse({}, status=400)
    if not isinstance(body, dict):
        return JsonResponse({}, status=400)

    return body


@csrf_exempt
@require_POST
def signin_request(request):
    body = read_json(request)
    if not isinstance(body, dict):
        return body
    # Minted SERVER-side and single-use. A page-built request would prove
    # nothing: the point is that this server knows it asked for this sign-in.
    try:
        minted = request_store.mint(APP_ORIGIN, ultidem_verify.SIGN_IN_FACTS)
    except ultidem_verify.SignInUnavailable as exc:
        print(f"presentation request not minted: {exc}", flush=True)
        return JsonResponse({"error": exc.code}, status=503)
    request.session["presentation"] = minted["nonce"]
    return JsonResponse({"request": minted})


@csrf_exempt
@require_POST
def signin_verify(request):
    body = read_json(request)
    if not isinstance(body, dict):
        return body

    # Consume first: whatever happens next, this nonce is spent.
    nonce = request.session.get("presentation")
    stored = request_store.take(nonce) if nonce and nonce == body.get("nonce") else None
    if stored is None:
        return JsonResponse({"verified": False, "reason": "NONCE_UNKNOWN_OR_REPLAYED"})

    result = ultidem_verify.verify_presentation(
        settings.ULTIDEM_VERIFIER_URL,
        request=stored,
        presentation=body.get("presentation"),
        origin=APP_ORIGIN,
    )
    if not result["ok"]:
        # Stable SDK reason codes — fine to log; keep the user-facing message
        # generic.
        print(f"direct sign-in rejected: {result['reason']}", flush=True)
        return JsonResponse({"verified": False, "reason": result["reason"]})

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
    return JsonResponse(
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
