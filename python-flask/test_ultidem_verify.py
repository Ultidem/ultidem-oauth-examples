"""Tests for the shared ``ultidem_verify`` helper.

The same file is byte-identical in python-django and python-fastapi (enforced
by ``scripts/check-shared-copies.sh``), so this one suite covers all three.
With the example dependencies installed, run ``python -m unittest`` from this directory.
"""

import base64
import io
import json
import os
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import Mock, patch

import age_check
import ultidem_verify


class CanonicalOriginTest(unittest.TestCase):
    """The SDK's origin rule, hand-ported: https, or http ONLY for loopback and
    .onion. A site on plain http elsewhere gets no pseudonym from Ultidem, so
    it must fail at startup, not at its users' first sign-in."""

    def test_https_origins(self):
        self.assertEqual(ultidem_verify.canonical_origin("https://App.Example.com/x"), "https://app.example.com")
        self.assertEqual(ultidem_verify.canonical_origin("https://app.example.com:443/"), "https://app.example.com")
        self.assertEqual(ultidem_verify.canonical_origin("https://app.example.com:8443"), "https://app.example.com:8443")

    def test_http_allowed_for_loopback_and_onion(self):
        self.assertEqual(ultidem_verify.canonical_origin("http://localhost:4003"), "http://localhost:4003")
        self.assertEqual(ultidem_verify.canonical_origin("http://127.0.0.1:4003"), "http://127.0.0.1:4003")
        self.assertEqual(ultidem_verify.canonical_origin("http://[::1]:4003"), "http://[::1]:4003")
        self.assertEqual(ultidem_verify.canonical_origin("http://localhost:80"), "http://localhost")
        self.assertEqual(
            ultidem_verify.canonical_origin("http://abcdefghij234567.onion"),
            "http://abcdefghij234567.onion",
        )

    def test_http_rejected_everywhere_else(self):
        for bad in (
            "http://app.example.com",
            "http://app.example.com:4003",
            "http://192.168.1.10:4003",
            "http://notlocalhost.example",
            "http://onion",  # ".onion" is a suffix rule, not a substring one
            "http://evil.example/.onion",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ultidem_verify.canonical_origin(bad)

    def test_non_origins_rejected(self):
        for bad in ("", "not a url", "ftp://app.example.com", "https://", "//app.example.com",
                    "https://user:pw@app.example.com"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ultidem_verify.canonical_origin(bad)


class ChunkedStream(io.RawIOBase):
    """A stream that hands back short reads, the way a socket does — so the
    limit cannot quietly depend on one read returning the whole body."""

    def __init__(self, data: bytes, chunk: int):
        self._data = data
        self._chunk = chunk
        self._pos = 0

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self._data) - self._pos
        take = min(size, self._chunk, len(self._data) - self._pos)
        out = self._data[self._pos:self._pos + take]
        self._pos += take
        return out


class ReadLimitedTest(unittest.TestCase):
    """The ceiling is enforced on the bytes actually READ. A Content-Length
    header is attacker-authored and a chunked body has none, so neither bounds
    what the process buffers; measuring after buffering has already spent the
    memory the ceiling protects."""

    def test_reads_a_body_under_the_limit(self):
        body = b'{"nonce":"abc"}'
        self.assertEqual(ultidem_verify.read_limited(io.BytesIO(body), 1024), body)

    def test_empty_body(self):
        self.assertEqual(ultidem_verify.read_limited(io.BytesIO(b""), 1024), b"")

    def test_body_of_exactly_the_limit_is_accepted(self):
        body = b"x" * 1024
        self.assertEqual(ultidem_verify.read_limited(io.BytesIO(body), 1024), body)
        self.assertEqual(ultidem_verify.read_limited(ChunkedStream(body, 7), 1024), body)

    def test_one_byte_over_the_limit_raises(self):
        with self.assertRaises(ultidem_verify.PresentationTooLarge):
            ultidem_verify.read_limited(io.BytesIO(b"x" * 1025), 1024)
        with self.assertRaises(ultidem_verify.PresentationTooLarge):
            ultidem_verify.read_limited(ChunkedStream(b"x" * 1025, 7), 1024)

    def test_never_buffers_past_the_limit(self):
        # A 10 MB body against a 1 KB ceiling: what matters is that the reader
        # stops, rather than materialising 10 MB and measuring it afterwards.
        stream = ChunkedStream(b"x" * (10 * 1024 * 1024), 4096)
        with self.assertRaises(ultidem_verify.PresentationTooLarge):
            ultidem_verify.read_limited(stream, 1024)
        self.assertLessEqual(stream._pos, 1024 + 4096)

    def test_default_limit_is_the_wire_contract_ceiling(self):
        self.assertEqual(ultidem_verify.PRESENTATION_BODY_LIMIT, 80 * 1024)
        with self.assertRaises(ultidem_verify.PresentationTooLarge):
            ultidem_verify.read_limited(io.BytesIO(b"x" * (ultidem_verify.PRESENTATION_BODY_LIMIT + 1)))


class LimitedBodyTest(unittest.TestCase):
    """The async (ASGI) readers feed chunks in by hand; same ceiling."""

    def test_feed_accumulates_then_raises(self):
        body = ultidem_verify.LimitedBody(10)
        body.feed(b"12345")
        body.feed(b"67890")
        self.assertEqual(body.value(), b"1234567890")
        with self.assertRaises(ultidem_verify.PresentationTooLarge):
            body.feed(b"1")

    def test_remaining_asks_for_one_byte_past_the_budget(self):
        body = ultidem_verify.LimitedBody(10)
        self.assertEqual(body.remaining, 11)
        body.feed(b"1234")
        self.assertEqual(body.remaining, 7)


def _b64url(value: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")


class StubServer:
    """A loopback stand-in for the IdP's client-binding endpoint and the
    sidecar's /entries + /verify. Records every request it answers."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                stub.calls.append((self.command, self.path, dict(self.headers), body))
                status, payload = stub.routes[self.path](self.headers, body)
                raw = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = _answer

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def binding_for(issuer: str, client_id: str, exp: int) -> str:
    header = _b64url({"alg": "ML-DSA-87", "typ": "ultidem-client-binding+jwt"})
    payload = _b64url({"iss": issuer, "sub": client_id, "origins": ["http://localhost:4003"],
                       "iat": exp - 86400, "exp": exp})
    return f"{header}.{payload}.c2ln"


class ClientBindingCacheTest(unittest.TestCase):
    """The request's ``client`` member: fetched with HTTP Basic, cached until an
    hour before ``exp``, and refused when it names another issuer."""

    def setUp(self):
        self.exp = int(time.time()) + 86400
        self.issuer_override = None

        def binding(headers, _body):
            want = "Basic " + base64.b64encode(b"cli_test:s3cret").decode()
            if headers.get("Authorization") != want:
                return 401, {"error": "invalid_client"}
            return 200, {"binding": binding_for(self.issuer_override or self.idp.url, "cli_test", self.exp)}

        self.idp = StubServer({"/api/oauth/client-binding": binding})
        self.addCleanup(self.idp.close)

    def test_fetches_once_and_caches(self):
        cache = ultidem_verify.ClientBindingCache(self.idp.url + "/", "cli_test", "s3cret")
        client = cache.client()
        self.assertEqual(client["issuer"], self.idp.url)
        self.assertEqual(client["id"], "cli_test")
        self.assertEqual(client["binding"].count("."), 2)
        self.assertIs(cache.client(), client)
        self.assertEqual(len(self.idp.calls), 1)

    def test_wrong_credentials_are_unavailable(self):
        cache = ultidem_verify.ClientBindingCache(self.idp.url, "cli_test", "wrong")
        with self.assertRaises(ultidem_verify.SignInUnavailable) as caught:
            cache.client()
        self.assertEqual(caught.exception.code, "client_binding_unavailable")

    def test_binding_for_another_issuer_is_refused(self):
        self.issuer_override = "https://oauth.example"
        cache = ultidem_verify.ClientBindingCache(self.idp.url, "cli_test", "s3cret")
        with self.assertRaises(ultidem_verify.SignInUnavailable) as caught:
            cache.client()
        self.assertIn("ULTIDEM_ISSUER_URI", str(caught.exception))

    def test_refetches_within_an_hour_of_expiry(self):
        self.exp = int(time.time()) + 1800
        cache = ultidem_verify.ClientBindingCache(self.idp.url, "cli_test", "s3cret")
        cache.client()
        cache.client()
        self.assertEqual(len(self.idp.calls), 2)


class MintTest(unittest.TestCase):
    """A minted request is v2, carries the client binding and the sidecar's
    entries, and is taken exactly once."""

    ENTRY = {"facts": ["bafkreiemail"], "disclose": ["v1"], "maxAgeDays": 365}

    def setUp(self):
        self.idp = StubServer({"/api/oauth/client-binding": lambda h, b: (
            200, {"binding": binding_for(self.idp.url, "cli_test", int(time.time()) + 86400)})})
        self.addCleanup(self.idp.close)

        def entries(_headers, body):
            if body["entries"][0]["fact"] != "email":
                return 200, {"ok": False, "reason": "UNKNOWN_FACT", "fact": body["entries"][0]["fact"]}
            return 200, {"ok": True, "credentials": [self.ENTRY]}

        self.sidecar = StubServer({"/entries": entries})
        self.addCleanup(self.sidecar.close)
        self.store = ultidem_verify.PresentationRequestStore(
            ultidem_verify.ClientBindingCache(self.idp.url, "cli_test", "s3cret"), self.sidecar.url
        )

    def test_mints_a_v2_request(self):
        request = self.store.mint("http://localhost:4003", ultidem_verify.SIGN_IN_FACTS)
        self.assertEqual(request["v"], 2)
        self.assertEqual(request["origin"], "http://localhost:4003")
        self.assertEqual(set(request["client"]), {"issuer", "id", "binding"})
        self.assertEqual(request["credentials"], [self.ENTRY])
        self.assertGreaterEqual(len(request["nonce"]), 22)
        self.assertEqual(self.sidecar.calls[0][3], {"entries": ultidem_verify.SIGN_IN_FACTS})
        self.assertEqual(self.store.take(request["nonce"]), request)
        self.assertIsNone(self.store.take(request["nonce"]))

    def test_identity_only_skips_the_sidecar(self):
        request = self.store.mint("http://localhost:4003", [])
        self.assertEqual(request["credentials"], [])
        self.assertEqual(self.sidecar.calls, [])

    def test_unknown_fact_is_unavailable(self):
        with self.assertRaises(ultidem_verify.SignInUnavailable) as caught:
            self.store.mint("http://localhost:4003", [{"fact": "shoe_size", "disclose": ["size"]}])
        self.assertEqual(caught.exception.code, "fact_definitions_unavailable")
        self.assertIn("shoe_size", str(caught.exception))

    def test_unreachable_sidecar_is_unavailable(self):
        self.sidecar.close()
        with self.assertRaises(ultidem_verify.SignInUnavailable):
            self.store.mint("http://localhost:4003", ultidem_verify.SIGN_IN_FACTS)


class VerifyPresentationTest(unittest.TestCase):
    """The sidecar's verdict, passed through: email from the top-level field,
    omitted as accept-sets, and every transport failure fails closed."""

    def test_accepted(self):
        sidecar = StubServer({"/verify": lambda h, b: (200, {
            "ok": True, "sub": "nym_x", "assurance": 1, "email": "a@b.c",
            "credentials": [{"name": "email", "disclosed": {"email": "a@b.c"}}], "omitted": [["bafkreiage"]],
        })})
        self.addCleanup(sidecar.close)
        result = ultidem_verify.verify_presentation(sidecar.url, request={"v": 2}, presentation={}, origin="http://localhost:4003")
        self.assertEqual(result["sub"], "nym_x")
        self.assertEqual(result["email"], "a@b.c")
        self.assertEqual(result["omitted"], [["bafkreiage"]])
        self.assertEqual(sidecar.calls[0][3]["origin"], "http://localhost:4003")

    def test_rejected_reason_passes_through(self):
        sidecar = StubServer({"/verify": lambda h, b: (200, {"ok": False, "reason": "INVALID_REQUEST"})})
        self.addCleanup(sidecar.close)
        result = ultidem_verify.verify_presentation(sidecar.url, request={}, presentation={}, origin="x")
        self.assertEqual(result, {"ok": False, "reason": "INVALID_REQUEST"})

    def test_unreachable_is_unavailable(self):
        result = ultidem_verify.verify_presentation("http://127.0.0.1:9", request={}, presentation={}, origin="x")
        self.assertEqual(result, {"ok": False, "reason": "VERIFIER_UNAVAILABLE"})


class IdTokenTest(unittest.TestCase):
    """The ID token of the redirect flow: the sidecar's /token verdict, then
    the nonce. Anything the sidecar does not confirm is refused."""

    def test_verified_and_nonce_matches(self):
        sidecar = StubServer({"/token": lambda h, b: (200, {"ok": True, "claims": {"sub": "nym_x", "nonce": "n-1"}})})
        self.addCleanup(sidecar.close)
        claims = ultidem_verify.id_token_claims(sidecar.url, {"id_token": "h.p.s"}, audience="cli", nonce="n-1")
        self.assertEqual(claims["sub"], "nym_x")
        self.assertEqual(sidecar.calls[0][3], {"token": "h.p.s", "audience": "cli", "typ": "JWT"})

    def test_sidecar_refusal_passes_through(self):
        sidecar = StubServer({"/token": lambda h, b: (200, {"ok": False, "reason": "TOKEN_ALG_UNSUPPORTED"})})
        self.addCleanup(sidecar.close)
        with self.assertRaises(ultidem_verify.IdTokenRefused) as caught:
            ultidem_verify.id_token_claims(sidecar.url, {"id_token": "h.p.s"}, audience="cli", nonce="n-1")
        self.assertEqual(caught.exception.reason, "TOKEN_ALG_UNSUPPORTED")

    def test_another_nonce_is_refused(self):
        sidecar = StubServer({"/token": lambda h, b: (200, {"ok": True, "claims": {"sub": "nym_x", "nonce": "other"}})})
        self.addCleanup(sidecar.close)
        with self.assertRaises(ultidem_verify.IdTokenRefused) as caught:
            ultidem_verify.id_token_claims(sidecar.url, {"id_token": "h.p.s"}, audience="cli", nonce="n-1")
        self.assertEqual(caught.exception.reason, "TOKEN_NONCE_MISMATCH")

    def test_no_token_or_no_sidecar_fails_closed(self):
        with self.assertRaises(ultidem_verify.IdTokenRefused):
            ultidem_verify.id_token_claims("http://127.0.0.1:9", {}, audience="cli", nonce="n")
        result = ultidem_verify.verify_token("http://127.0.0.1:9", "h.p.s", audience="cli")
        self.assertEqual(result, {"ok": False, "reason": "VERIFIER_UNAVAILABLE"})


class AgeCheckTest(unittest.TestCase):
    def setUp(self):
        self.age = age_check.AgeSession("one")
        self.now = int(time.time())
        self.store = ultidem_verify.PresentationRequestStore(Mock(), "sidecar")
        self.row = {"facts": ["id"], "disclose": ["v3"]}

    def test_complete_groups_and_proof_lifetime(self):
        def group(level, value):
            return {"verification": {"assurance_level": level}, "claims": {"age_over_18": value}}

        def check(groups, allow=False, sub="one", lifetime=900):
            claims = {"verified_claims": groups, "exp": self.now + lifetime, "sub": sub}
            return self.age.token(claims, allow)

        low, high = group("low", True), group("high", True)
        with patch("time.time", return_value=self.now):
            for groups in ([group("high", False), low], group("high", 1), group("unknown", True), None):
                self.assertEqual(check(groups), {"proof": None, "reason": "NOT_PROVEN"})
            self.assertEqual(check(high, sub="other")["reason"], "SUBJECT_NOT_SIGNED_IN_USER")
            self.assertEqual(check(low, True)["proof"]["exp"], self.now + 600)
            proof = check([high, low], True, lifetime=5)["proof"]
            self.assertEqual(proof["level"], "high")
            self.assertEqual(check(low, True), {"proof": proof})
            self.assertEqual(check(None), {"proof": proof, "reason": "NOT_PROVEN"})
        with patch("time.time", return_value=self.now + 5):
            self.assertIsNone(self.age.result()["proof"])

    def test_one_exchange_even_with_overlapping_callbacks(self):
        auth = {"url": "url", "state": "age.test", "code_verifier": "pkce", "nonce": "expected"}
        self.age.start(auth, False)
        query = {"state": auth["state"], "code": "code", "allowLowAge": "1"}
        self.assertIsNone(self.age.take(dict(query, state="wrong"), "uri"))
        with ThreadPoolExecutor(2) as pool:
            attempts = list(pool.map(lambda _: self.age.take(query, "uri"), range(2)))
        self.assertEqual(attempts.count(None), 1)
        self.assertIn(({"code": "code", "code_verifier": "pkce", "redirect_uri": "uri"},
                       "expected", False), attempts)
        self.age.start(auth, True)
        with patch("time.time", return_value=self.now + 301):
            self.assertIsNone(self.age.take(query, "uri"))
        self.assertEqual(self.age.result()["reason"], "REQUEST_EXPIRED")

    def mint(self, allow):
        with patch.object(ultidem_verify, "request_entries", return_value=[self.row]) as entries:
            result = self.age.request({"allowLowAge": allow}, self.store, "origin")
        entries.assert_called_once_with("sidecar", [
            {"fact": "age", "disclose": ["over_18"], "allowLowAge": allow is True}
        ])
        return result["request"]

    def test_overlap_spends_nonce_before_verifying_and_preserves_stronger_result(self):
        request = self.mint(True)
        body = {"nonce": request["nonce"], "request": {}, "presentation": {"v": 2}}
        entered, release = threading.Event(), threading.Event()

        def verify(*args, **kwargs):
            entered.set()
            self.assertTrue(release.wait(3))
            return {"ok": True, "sub": "one", "credentials": [{
                "fact": "id", "name": "age_estimate", "disclosed": {"over_18": 1},
                "assuranceLevel": "low", "exp": self.now + 500,
            }]}

        with patch.object(ultidem_verify, "verify_presentation", side_effect=verify) as sidecar:
            with ThreadPoolExecutor(1) as pool:
                pending = pool.submit(self.age.verify, body, self.store, "origin", "sidecar")
                self.assertTrue(entered.wait(3))
                try:
                    replay = self.age.verify(body, self.store, "origin", "sidecar")
                    self.assertEqual(replay, {"reason": "NONCE_UNKNOWN_OR_REPLAYED"})
                    proof = self.age.save("high", self.now + 100, False)
                finally:
                    release.set()
                self.assertEqual(pending.result(), proof)
            sidecar.assert_called_once_with("sidecar", request=request, presentation={"v": 2}, origin="origin")

    def test_direct_requires_matching_row_numeric_predicate_and_saved_choice(self):
        credential = {"fact": "id", "name": "age", "disclosed": {"over_18": 1},
                      "assuranceLevel": "substantial", "exp": self.now + 50}
        for change in ({"name": "email"}, {"fact": "other"}, {"disclosed": {"over_18": True}},
                       {"assuranceLevel": "low"}, {"exp": self.now}):
            body = {"nonce": self.mint(1)["nonce"], "allowLowAge": True}
            result = {"ok": True, "sub": "one", "credentials": [dict(credential, **change)]}
            with patch.object(ultidem_verify, "verify_presentation", return_value=result):
                verdict = self.age.verify(body, self.store, "origin", "sidecar")
            self.assertEqual(verdict, {"proof": None, "reason": "NOT_PROVEN"})

    def test_direct_low_evidence_and_expiry(self):
        for name, evidence in (("age_low", ", from a less certain document check"),
                               ("age_estimate", ", from an age estimate")):
            body = {"nonce": self.mint(True)["nonce"], "allowLowAge": False}
            credential = {"name": name, "fact": "id", "disclosed": {"over_18": 1},
                          "assuranceLevel": "low", "exp": self.now + 60}
            result = {"ok": True, "sub": "one", "credentials": [credential]}
            with patch.object(ultidem_verify, "verify_presentation", return_value=result):
                verdict = self.age.verify(body, self.store, "origin", "sidecar")
            self.assertEqual(verdict, {"proof": {"level": "low", "exp": self.now + 60, "evidence": evidence}})

    def test_missing_row_and_unreachable_sidecar(self):
        for reply, reason, status in (({"ok": False, "reason": "UNKNOWN_FACT"}, "no_checks_available", 200),
                                      (None, "SERVICE_UNAVAILABLE", 503)):
            with patch.object(ultidem_verify, "_http_json", return_value=reply):
                verdict = age_check.direct(self.age, "/age/request", {}, self.store, "origin", "sidecar")
            self.assertEqual(verdict, ({"reason": reason}, status))

    def test_logout_detaches_in_flight_result_even_for_same_subject(self):
        session = {"user": {"id_claims": {"sub": "one"}}}
        age_check.begin(session, "one")
        old = age_check.current(session)
        cookie = session.copy()
        age_check.end(session)
        age_check.begin(session, "one")
        self.addCleanup(age_check.end, session)
        old.save("high", self.now + 100, False)
        self.assertIsNone(age_check.current(cookie))
        self.assertEqual(age_check.current(session).result(), {"proof": None})


class CallbackTest(unittest.TestCase):
    def test_userinfo_failures_do_not_show_response_text_or_create_a_session(self):
        with patch.dict(os.environ, ULTIDEM_CLIENT_ID="client", ULTIDEM_CLIENT_SECRET="secret", SESSION_SECRET="test-only"):
            import app

        with patch.object(app, "oauth") as oauth, app.app.test_client() as client:
            provider = oauth.ultidem
            provider.authorize_access_token.return_value = {"userinfo": {"sub": "123"}}
            provider.load_server_metadata.return_value = {"userinfo_endpoint": "https://example.com"}
            response = provider.get.return_value
            response.json.side_effect = ValueError("private@example.com")
            for status in (503, 200):
                response.status_code = status
                result = client.get("/callback")
                self.assertEqual(result.status_code, 502)
                self.assertEqual(result.data, b"Invalid UserInfo" if status == 503 else b"Sign-in failed")
                with client.session_transaction() as session:
                    self.assertNotIn("user", session)


if __name__ == "__main__":
    unittest.main()
