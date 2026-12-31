import os

from django.urls import path
from django.views.static import serve

from . import views

# Served without Django's staticfiles app (this example is deliberately
# dependency-free) — single files at the exact paths the pages expect.
_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")

urlpatterns = [
    path("", views.home),
    path("login", views.login),
    path("callback", views.callback),
    path("profile", views.profile),
    path("age", views.age_start),
    path("age/result", views.age_result),
    path("age/request", views.age_direct),
    path("age/verify", views.age_direct),
    path("age.js", serve, {"document_root": _STATIC_DIR, "path": "age.js"}),
    path("logout", views.logout),
    path("signin/request", views.signin_request),
    path("signin/verify", views.signin_verify),
    path(
        "one-signin.css",
        serve,
        {"document_root": _STATIC_DIR, "path": "one-signin.css"},
    ),
    path(
        "one-signin-inline.js",
        serve,
        {"document_root": _STATIC_DIR, "path": "one-signin-inline.js"},
    ),
    path(
        "extension-signin.js",
        serve,
        {"document_root": _STATIC_DIR, "path": "extension-signin.js"},
    ),
]
