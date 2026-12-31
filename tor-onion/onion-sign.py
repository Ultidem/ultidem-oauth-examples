#!/usr/bin/env python3
"""Sign an Ultidem onion-verification challenge with a Tor v3 onion service key.

Usage:
    python3 onion-sign.py <path-to-hs_ed25519_secret_key-or-service-dir> "<challenge message>"

Prints the onion address derived from the key (check it matches your service)
and the base64 ed25519 signature to paste into the Ultidem developer dashboard.

Why this script exists: Tor stores the service identity key in *expanded*
form (the clamped scalar + prefix, not the 32-byte seed), which standard
ed25519 tools cannot sign with. This is a self-contained RFC 8032 signer
adapted for expanded keys — stdlib only, no dependencies, works offline.
Run it wherever the key lives (e.g. the box hosting the service, or wherever
you keep an offline master key). It never transmits anything.

See the developer dashboard for domain verification instructions.
"""

import base64
import hashlib
import os
import sys

# --- ed25519 (RFC 8032 reference math, expanded-key signing) -----------------

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, P - 2, P)


D = -121665 * _inv(121666) % P
I = pow(2, (P - 1) // 4, P)


def _x_recover(y: int) -> int:
    xx = (y * y - 1) * _inv(D * y * y + 1)
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = x * I % P
    if x % 2 != 0:
        x = P - x
    return x


_BY = 4 * _inv(5) % P
_B = (_x_recover(_BY), _BY)


def _edwards_add(p, q):
    x1, y1 = p
    x2, y2 = q
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + D * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - D * x1 * x2 * y1 * y2)
    return (x3 % P, y3 % P)


def _scalar_mult(p, e):
    q = (0, 1)
    while e > 0:
        if e & 1:
            q = _edwards_add(q, p)
        p = _edwards_add(p, p)
        e >>= 1
    return q


def _encode_point(p) -> bytes:
    x, y = p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def public_key_from_scalar(a: int) -> bytes:
    return _encode_point(_scalar_mult(_B, a))


def sign_expanded(a: int, prefix: bytes, public_key: bytes, message: bytes) -> bytes:
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L
    r_point = _encode_point(_scalar_mult(_B, r))
    k = int.from_bytes(
        hashlib.sha512(r_point + public_key + message).digest(), "little"
    ) % L
    s = (r + k * a) % L
    return r_point + s.to_bytes(32, "little")


# --- Tor key file + onion address --------------------------------------------

KEY_TAG = b"== ed25519v1-secret: type0 =="
KEY_FILE = "hs_ed25519_secret_key"


def load_expanded_key(path: str):
    if os.path.isdir(path):
        path = os.path.join(path, KEY_FILE)
    with open(path, "rb") as handle:
        blob = handle.read()
    if len(blob) != 96 or not blob.startswith(KEY_TAG):
        raise SystemExit(
            f"{path} doesn't look like a Tor v3 {KEY_FILE} file "
            "(expected 96 bytes starting with the ed25519v1-secret tag)."
        )
    a = int.from_bytes(blob[32:64], "little")
    prefix = blob[64:96]
    return a, prefix


def onion_address(public_key: bytes) -> str:
    version = b"\x03"
    checksum = hashlib.sha3_256(b".onion checksum" + public_key + version).digest()[:2]
    encoded = base64.b32encode(public_key + checksum + version).decode("ascii").lower()
    return encoded + ".onion"


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(__doc__.strip())
    key_path, message = sys.argv[1], sys.argv[2]
    if not message.startswith("ultidem-onion-verification-"):
        raise SystemExit(
            "The message must be the exact challenge shown in the Ultidem "
            "dashboard (it starts with 'ultidem-onion-verification-')."
        )
    a, prefix = load_expanded_key(key_path)
    public_key = public_key_from_scalar(a)
    signature = sign_expanded(a, prefix, public_key, message.encode("utf-8"))
    print(f"service address : {onion_address(public_key)}")
    print("(confirm this matches the .onion host you're verifying)")
    print()
    print(f"signature       : {base64.b64encode(signature).decode('ascii')}")


if __name__ == "__main__":
    main()
