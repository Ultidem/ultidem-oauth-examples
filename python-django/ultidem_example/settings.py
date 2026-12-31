"""Minimal Django settings for the Ultidem sign-in example.

Deliberately database-free: sessions live in signed cookies, so the whole
example is one runnable process with no migrations. In a real project you'd
keep your normal DATABASES/INSTALLED_APPS and just add the OAuth pieces.
"""

import os
from urllib.parse import urlsplit

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SECRET_KEY = os.environ.get("SESSION_SECRET", "").strip()
if not SECRET_KEY or SECRET_KEY in ("change-me", "dev-only-change-me"):
    raise RuntimeError("Generate SESSION_SECRET with openssl rand -hex 32")
DEBUG = False
SESSION_COOKIE_SAMESITE = "Lax"

INSTALLED_APPS: list[str] = []

MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
]

# Signed-cookie sessions -> no database needed for this example.
SESSION_ENGINE = "django.contrib.sessions.backends.signed_cookies"

ROOT_URLCONF = "ultidem_example.urls"
WSGI_APPLICATION = "ultidem_example.wsgi.application"

USE_TZ = True

# Ultidem OIDC (read by views.py via Authlib)
ULTIDEM_ISSUER_URI = os.environ.get("ULTIDEM_ISSUER_URI", "https://oauth.ultidem.com")
ULTIDEM_CLIENT_ID = os.environ.get("ULTIDEM_CLIENT_ID", "")
ULTIDEM_CLIENT_SECRET = os.environ.get("ULTIDEM_CLIENT_SECRET", "")
# APP_BASE_URL is this app's canonical origin — it must byte-match the page's
# window.location.origin: every proof is bound to it, and the client binding
# must list it.
APP_BASE_URL = os.environ.get("APP_BASE_URL", "http://localhost:4008")
host = urlsplit(APP_BASE_URL).hostname or ""
ALLOWED_HOSTS = [f"[{host}]" if ":" in host else host]
SESSION_COOKIE_SECURE = urlsplit(APP_BASE_URL).scheme == "https"
# The presentation-verifier sidecar (../verifier-sidecar): the Node process
# that runs @ultidem/sdk's verifySignInPresentation for this app. Loopback or
# compose-internal only — it is this app's trust root for the direct sign-in.
ULTIDEM_VERIFIER_URL = os.environ.get("ULTIDEM_VERIFIER_URL", "http://127.0.0.1:4100")

# Authlib's Django client reads provider config from this setting.
AUTHLIB_OAUTH_CLIENTS = {
    "ultidem": {
        "client_id": ULTIDEM_CLIENT_ID,
        "client_secret": ULTIDEM_CLIENT_SECRET,
    }
}
