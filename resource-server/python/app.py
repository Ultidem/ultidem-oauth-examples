"""Ultidem resource server — Flask + pqcrypto.

Checks the bearer token's ML-DSA-87 signature, issuer, audience, and expiry.
Only AKP keys from the provider's JWKS are accepted. Keys are cached for ten
minutes. An unknown kid triggers a refresh subject to a 30-second cooldown.

`pqcrypto` verifies ML-DSA-87 (FIPS 204) with an empty context.
"""

import base64
import json
import math
import os
import threading
import time

import requests
from flask import Flask, jsonify, request
from pqcrypto import InvalidSignatureError, ml_dsa_87
from urllib3.exceptions import HTTPError

ALG = "ML-DSA-87"
ISSUER = os.environ.get("ULTIDEM_ISSUER_URI", "https://oauth.ultidem.com")
AUDIENCE = os.getenv("ULTIDEM_AUDIENCE", "").strip()
if not AUDIENCE:
    raise RuntimeError("Set ULTIDEM_AUDIENCE to the expected client ID")
PORT = int(os.environ.get("PORT", "4015"))
# A real User-Agent matters: a default one is blocked with 403 by common
# WAF/proxy configs.
HEADERS = {"User-Agent": "ultidem-example-resource-server/1.0"}
discovery = requests.get(
    f"{ISSUER}/.well-known/openid-configuration", headers=HEADERS, timeout=10
).json()

if discovery.get("issuer") != ISSUER:
    raise RuntimeError("Unexpected discovery issuer")
app = Flask(__name__, static_folder=None)


class KeysUnavailable(Exception):
    pass


class InvalidToken(Exception):
    pass


def _b64url(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


class KeySet:
    """The provider's ML-DSA-87 keys by kid; any other entry is not a candidate."""

    def __init__(self, uri: str):
        self.uri = uri
        self.keys: dict = {}
        self.fetched_at = self.last_attempt = -math.inf
        self.lock = threading.Lock()

    def _load(self):
        self.last_attempt = time.monotonic()
        with requests.get(self.uri, headers=HEADERS, timeout=5, stream=True) as response:
            response.raise_for_status()
            raw = response.raw.read(1024 * 1024 + 1, decode_content=True)
            if len(raw) > 1024 * 1024:
                raise KeysUnavailable("JWKS too large")
            body = json.loads(raw)
        keys = {}
        if not isinstance(body, dict) or not isinstance(body.get("keys"), list):
            raise KeysUnavailable("invalid JWKS")
        for jwk in body["keys"]:
            if not isinstance(jwk, dict):
                continue
            if jwk.get("kty") != "AKP" or jwk.get("alg") != ALG or "priv" in jwk:
                continue
            try:
                pub = _b64url(jwk["pub"])
            except (KeyError, ValueError, TypeError):
                continue
            if isinstance(jwk.get("kid"), str) and len(pub) == ml_dsa_87.PUBLIC_KEY_SIZE:
                keys[jwk["kid"]] = pub
        self.keys, self.fetched_at = keys, time.monotonic()

    def get(self, kid):
        with self.lock:
            now = time.monotonic()
            if now - self.fetched_at > 600 or kid not in self.keys:
                if now - self.last_attempt < 30:
                    if self.last_attempt > self.fetched_at:
                        raise KeysUnavailable()
                    return None
                try:
                    self._load()
                except (requests.RequestException, HTTPError, ValueError, RecursionError) as err:
                    raise KeysUnavailable() from err
            return self.keys.get(kid)


keys = KeySet(discovery["jwks_uri"])


def verify_bearer():
    """Verify the bearer token; raise KeysUnavailable if verification must wait for keys."""
    auth = request.headers.get("Authorization", "")
    if not auth.lower().startswith("bearer "):
        raise ValueError("missing bearer token")
    parts = auth[7:].strip().split(".")
    if len(parts) != 3 or len(auth) > 32768 + 7:
        raise InvalidToken("malformed token")
    try:
        header = json.loads(_b64url(parts[0]))
        claims = json.loads(_b64url(parts[1]))
        signature = _b64url(parts[2])
    except ValueError as err:
        raise InvalidToken("malformed token") from err
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise InvalidToken("malformed token")
    if header.get("typ") != "at+jwt" or not isinstance(header.get("kid"), str):
        raise InvalidToken("wrong token type or key")
    if header.get("alg") != ALG:
        raise InvalidToken(f"alg {header.get('alg')} is not accepted")
    key = keys.get(header.get("kid"))
    if key is None:
        raise InvalidToken("unknown kid")
    try:
        ml_dsa_87.verify(key, f"{parts[0]}.{parts[1]}".encode(), signature)
    except (InvalidSignatureError, ValueError) as err:
        raise InvalidToken("bad signature") from err
    if claims.get("aud") != AUDIENCE or claims.get("azp", AUDIENCE) != AUDIENCE:
        raise InvalidToken("wrong audience")
    if claims.get("iss") != ISSUER:
        raise InvalidToken("wrong issuer")
    if not isinstance(claims.get("exp"), (int, float)) or not math.isfinite(claims["exp"]) or claims["exp"] <= time.time():
        raise InvalidToken("expired")
    return claims


@app.get("/api/me")
def me():
    try:
        claims = verify_bearer()
    except KeysUnavailable:
        return jsonify(error="temporarily_unavailable"), 503
    except (ValueError, InvalidToken, OverflowError, RecursionError):
        return jsonify(error="invalid_token"), 401, {"WWW-Authenticate": "Bearer"}

    print(f"verified token for sub={claims.get('sub')}", flush=True)
    return jsonify(verified=True, claims=claims)


if __name__ == "__main__":
    print(f"One resource server (python): http://localhost:{PORT}/api/me")
    app.run(host="0.0.0.0", port=PORT)
