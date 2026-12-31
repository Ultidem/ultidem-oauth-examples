"""Direct sign-in for a Python relying party.

A direct sign-in is an anonymous-credential PRESENTATION: the user's One
extension proves in zero knowledge that it holds credentials Ultidem issued,
bound to this site's origin, to a server-minted single-use nonce and to the
exact request, and discloses only what the request asked for. The subject
this site receives is a pseudonym for this app's OAuth CLIENT
(``sub = "nym_…"``) — the same value the OAuth redirect flow yields, and
different for each registered client.

What is this module's job (the relying party's):

* mint the presentation request (``"v": 2``) — this site's
  origin, its CLIENT BINDING (a JWS the IdP signs listing this client's
  origins, fetched with the client credentials: ``ClientBindingCache``), a
  fresh nonce, and the request entries for the facts it asks for — and keep
  its OWN copy (``PresentationRequestStore``);
* consume that copy exactly once when the presentation comes back;
* hand ``(request, presentation, origin)`` to the verifier and key the
  session on the ``sub`` it returns.

The local sidecar uses the Node SDK for both steps. POST /entries maps
fact names to signed slots. POST /verify checks the proofs against the
saved request and trusted issuer keys. Keep the sidecar private.
The OAuth redirect's ID token goes there too. Ultidem signs its tokens with
ML-DSA-87 (``alg: "ML-DSA-87"``) and nothing classical beside it,
which Authlib's JOSE layer does not verify. Each app hands Authlib a client
whose ``parse_id_token`` calls ``id_token_claims`` here: the sidecar's
``/token`` checks the signature against the IdP's JWKS, the issuer, the
audience and expiry, and this module checks the nonce.

ONE identical copy of this file lives in each of the three Python examples
(python-flask, python-django, python-fastapi) so each stays self-contained.
``scripts/check-shared-copies.sh`` (run in CI) fails if the copies ever drift;
edit python-flask's and copy it across. ``python-flask/test_ultidem_verify.py``
is this module's test suite — one suite covers all three copies, because the
drift check proves they are the same bytes. Standard library only.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from base64 import b64encode, urlsafe_b64decode
from typing import Optional
from urllib.parse import urlsplit

# Set your own User-Agent; default library ones may be refused.
_USER_AGENT = "ultidem-oauth-example/1.0"
_HTTP_TIMEOUT = 10

# Wire-contract ceiling for a presentation body (64 KB) plus envelope slack.
PRESENTATION_BODY_LIMIT = 80 * 1024


class PresentationTooLarge(ValueError):
    """A request body ran past ``PRESENTATION_BODY_LIMIT``."""


class LimitedBody:
    """Accumulate request-body chunks, refusing to buffer past ``limit``.

    The ceiling has to be enforced on the bytes actually READ. ``Content-Length``
    is attacker-authored and a chunked body has none, so trusting the header
    bounds nothing; and reading the whole body first and measuring it afterwards
    has already spent the memory the ceiling exists to protect. This is the
    ``io.LimitReader`` contract from the Go example, in a form both the blocking
    (WSGI) and the async (ASGI) readers below can share: feed chunks in, and the
    first byte past the limit raises.
    """

    def __init__(self, limit: int = PRESENTATION_BODY_LIMIT):
        self._limit = limit
        self._size = 0
        self._chunks: list = []

    @property
    def remaining(self) -> int:
        """How much to ask for next — the unused budget plus the one byte whose
        arrival proves the body is over the limit."""
        return self._limit - self._size + 1

    def feed(self, chunk: bytes) -> None:
        self._size += len(chunk)
        if self._size > self._limit:
            self._chunks.clear()
            raise PresentationTooLarge(f"body exceeds {self._limit} bytes")
        self._chunks.append(chunk)

    def value(self) -> bytes:
        return b"".join(self._chunks)


def read_limited(stream, limit: int = PRESENTATION_BODY_LIMIT) -> bytes:
    """Read a blocking byte stream, raising ``PresentationTooLarge`` at the
    first byte past ``limit``. Never buffers more than ``limit`` bytes."""
    body = LimitedBody(limit)
    while True:
        chunk = stream.read(body.remaining)
        if not chunk:
            return body.value()
        body.feed(chunk)

# What the direct sign-in asks for beyond the (implicit) identity credential.
# ``identity:core`` is always proven and never listed. Facts are named by
# their published definition's ``name`` and value names; the sidecar's
# ``/entries`` turns them into the wire form (fact IDs + slot names).
# ``disclose: []`` would prove a verified email exists without learning it;
# ``maxAgeDays`` also discloses the month the address was verified and bounds
# its age. An age threshold is ``{"fact": "age", "disclose": ["over_18"]}``,
# a citizenship ``{"fact": "citizen_gb", "disclose": ["citizen"]}``.
SIGN_IN_FACTS = [
    {"fact": "email", "disclose": ["email"], "maxAgeDays": 365},
]

# The presentation request wire version this module mints.
PRESENTATION_VERSION = 2


class SignInUnavailable(RuntimeError):
    """A request could not be minted. ``code`` is the JSON error to return
    with a 503: ``client_binding_unavailable`` or
    ``fact_definitions_unavailable``."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


class UnknownFact(SignInUnavailable):
    """The catalogue is available but cannot supply the requested row."""


_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def canonical_origin(base_url: str) -> str:
    """scheme://host[:port], lowercased, no path, no credentials — the origin
    each proof is bound to. Must byte-match the page's
    ``window.location.origin``.

    ``https``, or ``http`` ONLY for loopback (``localhost``, ``127.0.0.1``,
    ``[::1]``) and ``*.onion``: the same rule as the SDK's ``canonicalOrigin``
    and the IdP's origin policy. Ultidem mints no pseudonym for
    ``http://app.example.com``, so a site configured that way must fail HERE, at
    startup, rather than at its users' first sign-in.
    """
    parts = urlsplit(base_url)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password:
        raise ValueError(f"APP_BASE_URL is not an origin: {base_url}")
    if parts.scheme == "http" and host not in _LOOPBACK_HOSTS and not host.endswith(".onion"):
        raise ValueError(
            "APP_BASE_URL must be https; http is accepted only for loopback "
            f"and .onion: {base_url}"
        )
    try:
        port = parts.port
    except ValueError:  # a port that is not a number at all
        raise ValueError(f"APP_BASE_URL is not an origin: {base_url}") from None
    if ":" in host:  # IPv6 literal — an origin re-brackets it
        host = f"[{host}]"
    default = {"http": 80, "https": 443}[parts.scheme]
    if port is None or port == default:
        return f"{parts.scheme}://{host}"
    return f"{parts.scheme}://{host}:{port}"


def mint_nonce() -> str:
    """≥128-bit, printable-ASCII, single-use (43 chars base64url)."""
    return secrets.token_urlsafe(32)


def _b64url_json(part: str):
    try:
        return json.loads(urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, TypeError):
        return None


class ClientBindingCache:
    """This app's client binding, the request's ``client`` member.

    Subjects are keyed on the OAuth client, not the origin, so the request
    names the client, and the extension refuses a client whose binding — a
    JWS the IdP signs listing the client's origins — does not list the page's
    origin. Fetched from ``{issuer}/api/oauth/client-binding`` with the client
    credentials (HTTP Basic, like the token endpoint) and cached until an
    hour before it expires. A refresh that fails keeps serving the cached
    binding while it is still valid. The signature is checked by the
    extension and the verifier; here it is only decoded, to read ``exp`` and
    to catch a misconfigured issuer at the first sign-in.
    """

    def __init__(self, issuer: str, client_id: str, client_secret: str):
        self._issuer = issuer.rstrip("/")
        self._client_id = client_id
        self._client_secret = client_secret
        self._lock = threading.Lock()
        self._cached = None  # (client, expires_at)

    def client(self) -> dict:
        """``{"issuer", "id", "binding"}``; raises ``SignInUnavailable``."""
        now = time.time()
        with self._lock:
            if self._cached and self._cached[1] - 3600 > now:
                return self._cached[0]
            try:
                self._cached = self._load()
            except SignInUnavailable:
                if self._cached and self._cached[1] - 60 > now:
                    return self._cached[0]
                raise
            return self._cached[0]

    def _load(self):
        basic = b64encode(f"{self._client_id}:{self._client_secret}".encode("utf-8")).decode("ascii")
        body = _http_json(
            "GET", self._issuer + "/api/oauth/client-binding", headers={"Authorization": "Basic " + basic}
        )
        binding = body.get("binding") if body and "__http_error__" not in body else None
        parts = binding.split(".") if isinstance(binding, str) else []
        payload = _b64url_json(parts[1]) if len(parts) == 3 else None
        if not isinstance(payload, dict) or payload.get("sub") != self._client_id \
                or not isinstance(payload.get("exp"), int):
            status = body.get("__http_error__") if body else None
            raise SignInUnavailable(
                "client_binding_unavailable",
                f"client binding fetch failed (HTTP {status})" if status else "client binding fetch failed",
            )
        if payload.get("iss") != self._issuer:
            raise SignInUnavailable(
                "client_binding_unavailable",
                f"client binding names issuer {payload.get('iss')}, expected {self._issuer}"
                " — check ULTIDEM_ISSUER_URI",
            )
        return {"issuer": self._issuer, "id": self._client_id, "binding": binding}, payload["exp"]


def request_entries(verifier_url: str, facts: list) -> list:
    """The ``credentials`` of a request, from fact names: POST ``/entries`` to
    the sidecar, which resolves each name against the published definitions
    (each rehashed to its ID). Raises ``SignInUnavailable`` when the sidecar
    cannot answer or does not know a fact."""
    data = _http_json(
        "POST",
        verifier_url.rstrip("/") + "/entries",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"entries": facts}).encode("utf-8"),
    )
    if data is None or "__http_error__" in data:
        raise SignInUnavailable("fact_definitions_unavailable", "verifier sidecar unreachable")
    if data.get("ok") is not True or not isinstance(data.get("credentials"), list):
        detail = str(data.get("reason", "")) + (f" {data['fact']}" if data.get("fact") else "")
        if data.get("reason") == "UNKNOWN_FACT":
            raise UnknownFact("fact_definitions_unavailable", detail)
        raise SignInUnavailable("fact_definitions_unavailable", detail)
    return data["credentials"]


class PresentationRequestStore:
    """Pending presentation requests keyed by nonce.

    One entry per sign-in attempt, taken (deleted) exactly once at
    verification — that single removal is what makes a replay find nothing.
    In-process only (fine for a single-instance demo); a multi-instance
    deployment would back this with Redis.
    """

    def __init__(self, bindings: ClientBindingCache, verifier_url: str, ttl_seconds: int = 300):
        self._bindings = bindings
        self._verifier_url = verifier_url
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._entries: dict = {}

    def mint(self, origin: str, facts: list) -> dict:
        """Build and remember a request for ``origin`` asking for ``facts``
        (``SIGN_IN_FACTS`` shape; ``[]`` for identity only). Raises
        ``SignInUnavailable`` when the client binding or the fact definitions
        cannot be had — answer 503, never a request the extension refuses."""
        client = self._bindings.client()
        credentials = request_entries(self._verifier_url, facts) if facts else []
        request = {
            "v": PRESENTATION_VERSION,
            "origin": origin,
            "client": client,
            "nonce": mint_nonce(),
            "credentials": credentials,
        }
        now = time.time()
        with self._lock:
            for nonce, (_, expires_at) in list(self._entries.items()):
                if expires_at <= now:
                    del self._entries[nonce]
            # The global store holds 128 requests and evicts the oldest.
            # In production, add a rate limit per client.
            if len(self._entries) >= 128:
                del self._entries[next(iter(self._entries))]
            self._entries[request["nonce"]] = (request, now + self._ttl)
        return request

    def take(self, nonce: Optional[str]) -> Optional[dict]:
        """Return the stored request for ``nonce`` and forget it; ``None`` if
        unknown, already used, or expired."""
        if not isinstance(nonce, str) or not nonce:
            return None
        with self._lock:
            entry = self._entries.pop(nonce, None)
        if entry is None:
            return None
        request, expires_at = entry
        return request if expires_at > time.time() else None


def _http_json(method: str, url: str, *, headers: dict, body: Optional[bytes] = None) -> Optional[dict]:
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("User-Agent", _USER_AGENT)
    req.add_header("Accept", "application/json")
    for name, value in headers.items():
        req.add_header(name, value)
    try:
        with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:  # 4xx/5xx — read the body but treat as error
        try:
            raw = exc.read()
            data = json.loads(raw)
            return {"__http_error__": exc.code, **data} if isinstance(data, dict) else {"__http_error__": exc.code}
        except (ValueError, OSError):
            return {"__http_error__": exc.code}
    except (urllib.error.URLError, OSError, TimeoutError):
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


# --- ID tokens: verification via the sidecar ----------------------------------


class IdTokenRefused(RuntimeError):
    """The sidecar did not confirm an ID token; ``reason`` is its stable code."""

    def __init__(self, reason: str):
        super().__init__(f"id_token refused: {reason}")
        self.reason = reason


def verify_token(verifier_url: str, token: str, *, audience: str, typ: str = "JWT") -> dict:
    """Check one of the IdP's tokens (ML-DSA-87) through the sidecar's ``/token``.

    Returns ``{"ok": True, "claims"}`` or ``{"ok": False, "reason"}``. Any
    transport failure is ``VERIFIER_UNAVAILABLE``: fail closed.
    """
    if not isinstance(token, str) or not token:
        return {"ok": False, "reason": "TOKEN_MALFORMED"}
    body = json.dumps({"token": token, "audience": audience, "typ": typ}).encode("utf-8")
    data = _http_json(
        "POST",
        verifier_url.rstrip("/") + "/token",
        headers={"Content-Type": "application/json"},
        body=body,
    )
    if data is None or "__http_error__" in data:
        return {"ok": False, "reason": "VERIFIER_UNAVAILABLE"}
    if data.get("ok") is not True or not isinstance(data.get("claims"), dict):
        return {"ok": False, "reason": str(data.get("reason", "TOKEN_SIGNATURE_INVALID"))}
    return {"ok": True, "claims": data["claims"]}


def id_token_claims(verifier_url: str, token: dict, *, audience: str, nonce: str) -> dict:
    """The claims of the ``id_token`` in an Authlib token response, once the
    sidecar has verified it and its ``nonce`` is the one this sign-in sent.
    Raises ``IdTokenRefused`` otherwise."""
    result = verify_token(verifier_url, token.get("id_token"), audience=audience)
    if not result["ok"]:
        raise IdTokenRefused(result["reason"])
    claims = result["claims"]
    if not isinstance(nonce, str) or claims.get("nonce") != nonce:
        raise IdTokenRefused("TOKEN_NONCE_MISMATCH")
    return claims


# --- Direct sign-in: verification via the sidecar -----------------------------


def verify_presentation(verifier_url: str, *, request: dict, presentation, origin: str) -> dict:
    """Verify one presentation against the request THIS server minted for it.

    POSTs ``{request, presentation, origin}`` to the verifier sidecar, which
    runs ``@ultidem/sdk``'s ``verifySignInPresentation``. Returns
    ``{"ok": True, "sub", "assurance", "email", "credentials", "omitted"}`` or
    ``{"ok": False, "reason"}`` with the SDK's stable reason code (log it;
    show the user one generic failure). Any transport failure is
    ``VERIFIER_UNAVAILABLE`` — fail closed, never accept a sign-in the
    verifier did not confirm.

    Each credential carries its definition's ``name`` and ``label`` and its
    disclosed values keyed by value name (``email``, ``over_18``);
    ``email`` is the ``email`` fact's value, or ``None``.

    ``omitted`` lists requested entries (each as its accept-set of fact IDs)
    with NO proof in the presentation: the user declined them or does not
    hold them, indistinguishable by design. Not a failure — but anything that
    depended on a requested credential MUST check this list (or
    ``credentials``) before granting it.
    """
    body = json.dumps(
        {"request": request, "presentation": presentation, "origin": origin}
    ).encode("utf-8")
    data = _http_json(
        "POST",
        verifier_url.rstrip("/") + "/verify",
        headers={"Content-Type": "application/json"},
        body=body,
    )
    if data is None or "__http_error__" in data:
        return {"ok": False, "reason": "VERIFIER_UNAVAILABLE"}
    if data.get("ok") is not True or not isinstance(data.get("sub"), str):
        return {"ok": False, "reason": str(data.get("reason", "INVALID_PROOF"))}
    email = data.get("email")
    return {
        "ok": True,
        "sub": data["sub"],
        "assurance": data.get("assurance"),
        "email": email if isinstance(email, str) else None,
        "credentials": data.get("credentials") or [],
        "omitted": data.get("omitted") or [],
    }
