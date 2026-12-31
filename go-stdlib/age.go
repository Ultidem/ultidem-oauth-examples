package main

import (
	_ "embed"
	"encoding/json"
	"mime"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

//go:embed age.js
var ageJS []byte

type ageProof struct {
	Level    string `json:"level"`
	Exp      int64  `json:"exp"`
	Evidence string `json:"evidence"`
}
type ageResult struct {
	Proof  *ageProof `json:"proof"`
	Reason string    `json:"reason,omitempty"`
}

// One per login. Consume under the lock, do network I/O outside it, then
// compare against the latest proof. Logout drops the whole session.
type ageSession struct {
	sync.Mutex
	auth      authRequest
	allowLow  bool
	direct    requestEntry
	directLow bool
	result    ageResult
}

func (a *ageSession) takeAuth(state string) (authRequest, bool, bool) {
	a.Lock()
	defer a.Unlock()
	req := a.auth
	if state != req.state || !req.expires.After(time.Now()) {
		return authRequest{}, false, false
	}
	a.auth = authRequest{}
	return req, a.allowLow, true
}

func (a *ageSession) takeDirect(nonce string) (map[string]any, bool) {
	a.Lock()
	defer a.Unlock()
	req := a.direct
	if nonce == "" || req.request["nonce"] != nonce || !req.expiresAt.After(time.Now()) {
		return nil, false
	}
	a.direct = requestEntry{}
	return req.request, a.directLow
}

func rank(level string) int {
	switch level {
	case "high":
		return 3
	case "substantial":
		return 2
	case "low":
		return 1
	}
	return 0
}

func (a *ageSession) current() ageResult {
	if p := a.result.Proof; p != nil && p.Exp <= time.Now().Unix() {
		a.result.Proof = nil
	}
	return a.result
}

func (a *ageSession) fail(reason string) ageResult {
	a.Lock()
	defer a.Unlock()
	a.result.Reason = reason
	return a.current()
}

func notProvenReason(low bool) string {
	if low {
		return "NOT_PROVEN_OPTIONAL"
	}
	return "NOT_PROVEN"
}

func (a *ageSession) save(level string, expiry any, low bool, name string) ageResult {
	a.Lock()
	defer a.Unlock()
	prior := a.current().Proof
	now := time.Now().Unix()
	exp, _ := expiry.(float64)
	a.result.Reason = ""
	if int64(exp) <= now || rank(level) == 0 || level == "low" && !low {
		a.result.Reason = notProvenReason(low)
		return a.result
	}
	if prior == nil || rank(level) >= rank(prior.Level) {
		evidence := ", from a passport or wallet licence"
		if level == "low" {
			switch name {
			case "age_estimate":
				evidence = ", from an age estimate"
			case "age", "age_low":
				evidence = ", from a less certain document check"
			default:
				evidence = ", from an estimate or a less certain document check (such as a physical licence)"
			}
		}
		a.result.Proof = &ageProof{level, min(int64(exp), now+600), evidence}
	}
	return a.result
}

func ageLevel(groups any) string {
	list, ok := groups.([]any)
	if !ok {
		list = []any{groups}
	}
	best := ""
	for _, item := range list {
		group, _ := item.(map[string]any)
		claims, _ := group["claims"].(map[string]any)
		verification, _ := group["verification"].(map[string]any)
		level, _ := verification["assurance_level"].(string)
		if claims["age_over_18"] == true && rank(level) > rank(best) {
			best = level
		}
	}
	return best
}

func (a *ageSession) callback(r *http.Request, conf oauth2.Config, verifier, sub string) {
	q := r.URL.Query()
	req, low, ok := a.takeAuth(q.Get("state"))
	if !ok || q.Has("error") || q.Get("code") == "" {
		if ok && q.Get("error") == "access_denied" {
			a.fail("DECLINED")
		} else {
			a.fail("REQUEST_EXPIRED")
		}
		return
	}
	token, err := conf.Exchange(r.Context(), q.Get("code"), oauth2.VerifierOption(req.pkceVerifier))
	if err != nil {
		a.fail("REQUEST_EXPIRED")
		return
	}
	raw, _ := token.Extra("id_token").(string)
	checked := verifyToken(verifier, raw, conf.ClientID, req.nonce, "JWT")
	switch {
	case !checked.OK:
		a.fail("REQUEST_EXPIRED")
	case checked.Claims["sub"] != sub:
		a.fail("SUBJECT_NOT_SIGNED_IN_USER")
	default:
		a.save(ageLevel(checked.Claims["verified_claims"]), checked.Claims["exp"], low, "")
	}
}

func (a *ageSession) presentation(sub string, req map[string]any, low bool, v verifyResult) ageResult {
	if !v.OK {
		return a.fail(v.Reason)
	}
	if v.Sub != sub {
		return a.fail("SUBJECT_NOT_SIGNED_IN_USER")
	}
	rows, _ := req["credentials"].([]any)
	if len(rows) == 1 {
		row, _ := rows[0].(map[string]any)
		facts, _ := row["facts"].([]any)
		for _, c := range v.Credentials {
			fact, _ := c["fact"].(string)
			name, _ := c["name"].(string)
			level, _ := c["assuranceLevel"].(string)
			d, _ := c["disclosed"].(map[string]any)
			allowed := name == "age" || low && (name == "age_low" || name == "age_estimate")
			if allowed && fact != "" && slices.Contains(facts, any(fact)) && d["over_18"] == float64(1) {
				return a.save(level, c["exp"], low, name)
			}
		}
	}
	return a.fail(notProvenReason(low))
}

func (a *ageSession) start(w http.ResponseWriter, r *http.Request, conf oauth2.Config) {
	low := r.URL.Query().Get("allowLowAge") == "1"
	verification := map[string]any{"trust_framework": nil}
	if low {
		verification["assurance_level"] = map[string]any{"values": []string{"low", "substantial", "high"}}
	}
	group := map[string]any{"verification": verification, "claims": map[string]any{"age_over_18": nil}}
	claims, _ := json.Marshal(map[string]any{"id_token": map[string]any{"verified_claims": group}})
	req := authRequest{
		expires:      time.Now().Add(5 * time.Minute),
		state:        "age." + oauth2.GenerateVerifier(),
		pkceVerifier: oauth2.GenerateVerifier(),
		nonce:        oauth2.GenerateVerifier(),
	}
	a.Lock()
	a.auth, a.allowLow = req, low
	a.Unlock()
	location := conf.AuthCodeURL(req.state,
		oauth2.S256ChallengeOption(req.pkceVerifier), oidc.Nonce(req.nonce),
		oauth2.SetAuthURLParam("prompt", "consent"), oauth2.SetAuthURLParam("claims", string(claims)))
	http.Redirect(w, r, location, http.StatusFound)
}

func ageRoutes(conf oauth2.Config, requests *presentationRequestStore, origin string) http.HandlerFunc {
	conf.Scopes = []string{oidc.ScopeOpenID}
	http.HandleFunc("GET /age.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Write(ageJS)
	})
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		user, ok := currentSession(r)
		sub, _ := user.IDClaims["sub"].(string)
		if !ok || sub == "" {
			w.WriteHeader(401)
			return
		}
		a := user.age
		switch r.URL.Path {
		case "/age/result":
			a.Lock()
			result := a.current()
			a.Unlock()
			writeJSON(w, 200, result)
			return
		case "/callback":
			a.callback(r, conf, requests.verifierURL, sub)
			http.Redirect(w, r, "/profile", 302)
			return
		case "/age":
			a.start(w, r, conf)
			return
		}
		content, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		raw, err := readLimitedBody(r.Body, presentationBodyLimit)
		var body map[string]json.RawMessage
		if content != "application/json" || err != nil || json.Unmarshal(raw, &body) != nil || body == nil {
			w.WriteHeader(400)
			return
		}
		if r.URL.Path == "/age/request" {
			low := string(body["allowLowAge"]) == "true"
			req, err := requests.build(origin, []map[string]any{{"fact": "age", "disclose": []string{"over_18"}, "allowLowAge": low}})
			if err != nil {
				if e, ok := err.(*signInUnavailable); ok && e.Reason == "UNKNOWN_FACT" {
					writeJSON(w, 200, map[string]string{"reason": "no_checks_available"})
				} else {
					writeJSON(w, 503, map[string]string{"reason": "SERVICE_UNAVAILABLE"})
				}
				return
			}
			a.Lock()
			a.direct, a.directLow = requestEntry{req, time.Now().Add(requests.ttl)}, low
			a.Unlock()
			writeJSON(w, 200, map[string]any{"request": req})
			return
		}
		var nonce string
		_ = json.Unmarshal(body["nonce"], &nonce)
		req, low := a.takeDirect(nonce)
		if req == nil {
			writeJSON(w, 200, map[string]string{"reason": "NONCE_UNKNOWN_OR_REPLAYED"})
			return
		}
		verdict := verifyPresentation(requests.verifierURL, req, body["presentation"], origin)
		if verdict.Reason == "VERIFIER_UNAVAILABLE" {
			writeJSON(w, 503, map[string]string{"reason": "SERVICE_UNAVAILABLE"})
			return
		}
		writeJSON(w, 200, a.presentation(sub, req, low, verdict))
	}
	for _, route := range []string{"GET /age", "GET /age/result", "POST /age/request", "POST /age/verify"} {
		http.HandleFunc(route, handler)
	}
	return handler
}
