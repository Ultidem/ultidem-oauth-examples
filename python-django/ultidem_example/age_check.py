"""Profile age checks shared by the three single-process Authlib examples."""

import json
import math
import secrets
import threading
import time

from authlib.common.security import generate_token

if __package__:
    from . import ultidem_verify
else:
    import ultidem_verify


LEVELS = ("low", "substantial", "high")
NO_STORE = {"Cache-Control": "no-store"}


def authorization_params(allow_low):
    verification = {"trust_framework": None}
    if allow_low:
        verification["assurance_level"] = {"values": LEVELS}
    group = {"verification": verification, "claims": {"age_over_18": None}}
    return {
        "scope": "openid", "prompt": "consent", "state": "age." + generate_token(),
        "claims": json.dumps({"id_token": {"verified_claims": group}}),
    }


def token_level(groups):
    best = None
    if not isinstance(groups, list):
        groups = [groups]
    for group in groups:
        if not isinstance(group, dict):
            continue
        claims, verification = group.get("claims"), group.get("verification")
        if not isinstance(claims, dict) or claims.get("age_over_18") is not True:
            continue
        level = verification.get("assurance_level") if isinstance(verification, dict) else None
        if level in LEVELS and (not best or LEVELS.index(level) > LEVELS.index(best)):
            best = level
    return best


def evidence(level, name):
    if level != "low":
        return ", from a passport or wallet licence"
    if name == "age_estimate":
        return ", from an age estimate"
    if name in ("age", "age_low"):
        return ", from a less certain document check"
    return ", from an estimate or a less certain document check (such as a physical licence)"


class AgeSession:
    """Lock only local state. Consume each challenge before any network call."""

    def __init__(self, sub):
        self.sub = sub
        self.lock = threading.RLock()
        self.pending = self.direct = self.proof = self.reason = None

    def result(self):
        with self.lock:
            if self.proof and self.proof["exp"] <= time.time():
                self.proof = None
            result = {"proof": self.proof}
            if self.reason:
                result["reason"] = self.reason
            return result

    def error(self, reason):
        with self.lock:
            self.reason = reason
            return self.result()

    def save(self, level, exp, allow_low, name=None):
        with self.lock:
            now = int(time.time())
            valid_exp = type(exp) is int or (type(exp) is float and math.isfinite(exp))
            if not valid_exp or exp <= now or level not in LEVELS or (level == "low" and not allow_low):
                return self.error("NOT_PROVEN_OPTIONAL" if allow_low else "NOT_PROVEN")
            prior = self.result()["proof"]
            self.reason = None
            if not prior or LEVELS.index(level) >= LEVELS.index(prior["level"]):
                self.proof = {"level": level, "exp": min(exp, now + 600),
                              "evidence": evidence(level, name)}
            return self.result()

    def start(self, authorization, allow_low):
        with self.lock:
            self.pending = (authorization, allow_low, time.time() + 300)
        return authorization["url"]

    def take(self, query, redirect_uri):
        with self.lock:
            if not self.pending or self.pending[0]["state"] != query.get("state"):
                self.error("REQUEST_EXPIRED")
                return None
            auth, allow_low, expires = self.pending
            self.pending = None
        expired = expires <= time.time()
        if expired or "error" in query or not query.get("code"):
            declined = not expired and query.get("error") == "access_denied"
            self.error("DECLINED" if declined else "REQUEST_EXPIRED")
            return None
        exchange = {"redirect_uri": redirect_uri, "code": query["code"],
                    "code_verifier": auth["code_verifier"]}
        return exchange, auth["nonce"], allow_low

    def token(self, claims, allow_low):
        if claims.get("sub") != self.sub:
            return self.error("SUBJECT_NOT_SIGNED_IN_USER")
        return self.save(token_level(claims.get("verified_claims")), claims.get("exp"), allow_low)

    def request(self, body, store, origin):
        allow_low = body.get("allowLowAge") is True
        entry = {"fact": "age", "disclose": ["over_18"], "allowLowAge": allow_low}
        minted = store.mint(origin, [entry])
        with self.lock:
            self.direct = (minted["nonce"], allow_low)
        return {"request": minted}

    def verify(self, body, store, origin, verifier):
        with self.lock:
            if not self.direct or self.direct[0] != body.get("nonce"):
                return {"reason": "NONCE_UNKNOWN_OR_REPLAYED"}
            nonce, allow_low = self.direct
            self.direct = None
            stored = store.take(nonce)
        if not stored:
            return {"reason": "NONCE_UNKNOWN_OR_REPLAYED"}
        result = ultidem_verify.verify_presentation(
            verifier, request=stored, presentation=body.get("presentation"), origin=origin
        )
        if result.get("reason") == "VERIFIER_UNAVAILABLE":
            raise ultidem_verify.SignInUnavailable("verifier_unavailable")
        if not result["ok"]:
            return self.error(result["reason"])
        if result["sub"] != self.sub:
            return self.error("SUBJECT_NOT_SIGNED_IN_USER")
        names = ("age", "age_low", "age_estimate") if allow_low else ("age",)
        for credential in result["credentials"]:
            value = credential.get("disclosed", {}).get("over_18")
            if (credential.get("name") in names
                    and credential.get("fact") in stored["credentials"][0]["facts"]
                    and type(value) in (int, float) and value == 1):
                return self.save(credential.get("assuranceLevel"), credential.get("exp"),
                                 allow_low, credential["name"])
        return self.error("NOT_PROVEN_OPTIONAL" if allow_low else "NOT_PROVEN")


# Signed cookies can be replayed. Only a random per-login handle goes in
# the cookie. Removing it here also detaches any in-flight verification.
_sessions = {}
_lock = threading.Lock()


def begin(session, sub):
    key = secrets.token_urlsafe(32)
    with _lock:
        if len(_sessions) >= 1024:
            del _sessions[next(iter(_sessions))]
        _sessions[key] = AgeSession(sub)
    session["age_id"] = key


def current(session):
    sub = session.get("user", {}).get("id_claims", {}).get("sub")
    with _lock:
        age = _sessions.get(session.get("age_id"))
        return age if age and sub and age.sub == sub else None


def end(session):
    with _lock:
        _sessions.pop(session.get("age_id"), None)


def callback(age, client, query, redirect_uri):
    pending = age.take(query, redirect_uri)
    if pending:
        exchange, nonce, allow_low = pending
        try:
            token = client.fetch_access_token(**exchange)
            age.token(client.parse_id_token(token, nonce), allow_low)
        except Exception:
            # Token errors can contain the provider's response body.
            age.error("REQUEST_EXPIRED")


def direct(age, path, body, store, origin, verifier):
    try:
        if path == "/age/request":
            return age.request(body, store, origin), 200
        return age.verify(body, store, origin, verifier), 200
    except ultidem_verify.UnknownFact:
        return {"reason": "no_checks_available"}, 200
    except ultidem_verify.SignInUnavailable:
        return {"reason": "SERVICE_UNAVAILABLE"}, 503
