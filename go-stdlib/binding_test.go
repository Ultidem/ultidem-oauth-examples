package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A compact JWS with the given payload; the signature is not checked here
// (the extension and the verifier do that), only the payload is read.
func fakeBinding(t *testing.T, payload map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	return enc(map[string]any{"alg": "ML-DSA-87", "typ": "ultidem-client-binding+jwt"}) + "." + enc(payload) + ".c2ln"
}

// fakeIdP serves /api/oauth/client-binding for cli_test:secret; iss is the
// issuer the binding names ("" = the server's own URL).
func fakeIdP(t *testing.T, iss string, exp int64, hits *atomic.Int32, down *atomic.Bool) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/oauth/client-binding" || down.Load() {
			http.Error(w, "nope", http.StatusServiceUnavailable)
			return
		}
		if id, secret, ok := r.BasicAuth(); !ok || id != "cli_test" || secret != "secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		hits.Add(1)
		issuer := iss
		if issuer == "" {
			issuer = srv.URL
		}
		json.NewEncoder(w).Encode(map[string]any{"binding": fakeBinding(t, map[string]any{
			"iss": issuer, "sub": "cli_test", "origins": []string{"http://localhost:4005"},
			"iat": time.Now().Unix(), "exp": exp,
		})})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestClientBindingFetchedOnceAndCached(t *testing.T) {
	var hits atomic.Int32
	var down atomic.Bool
	idp := fakeIdP(t, "", time.Now().Unix()+86400, &hits, &down)
	cache := newClientBindingCache(idp.URL+"/", "cli_test", "secret")
	for i := 0; i < 3; i++ {
		client, err := cache.client()
		if err != nil {
			t.Fatal(err)
		}
		if client["issuer"] != idp.URL || client["id"] != "cli_test" || client["binding"] == "" {
			t.Fatalf("client = %v", client)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("fetched %d times, want 1", hits.Load())
	}
}

func TestClientBindingServesCachedThroughOutageUntilNearExpiry(t *testing.T) {
	var hits atomic.Int32
	var down atomic.Bool
	// Inside the refresh hour: every call refetches, and an outage falls back.
	idp := fakeIdP(t, "", time.Now().Unix()+1800, &hits, &down)
	cache := newClientBindingCache(idp.URL, "cli_test", "secret")
	if _, err := cache.client(); err != nil {
		t.Fatal(err)
	}
	down.Store(true)
	if _, err := cache.client(); err != nil {
		t.Fatalf("outage with a still-valid binding: %v", err)
	}
	cache.expiresAt = time.Now().Unix() + 30 // within a minute of expiry
	var unavailable *signInUnavailable
	if _, err := cache.client(); !errors.As(err, &unavailable) || unavailable.Code != "client_binding_unavailable" {
		t.Fatalf("near-expiry outage: err = %v", err)
	}
}

func TestClientBindingRejectsAnotherIssuer(t *testing.T) {
	var hits atomic.Int32
	var down atomic.Bool
	idp := fakeIdP(t, "https://elsewhere.example", time.Now().Unix()+86400, &hits, &down)
	_, err := newClientBindingCache(idp.URL, "cli_test", "secret").client()
	if err == nil || !strings.Contains(err.Error(), "ULTIDEM_ISSUER_URI") {
		t.Fatalf("err = %v", err)
	}
}

func TestClientBindingWrongCredentials(t *testing.T) {
	var hits atomic.Int32
	var down atomic.Bool
	idp := fakeIdP(t, "", time.Now().Unix()+86400, &hits, &down)
	var unavailable *signInUnavailable
	if _, err := newClientBindingCache(idp.URL, "cli_test", "wrong").client(); !errors.As(err, &unavailable) {
		t.Fatalf("err = %v", err)
	}
}

// fakeSidecar answers /entries: email is known, anything else is not.
func fakeSidecar(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Entries []map[string]any `json:"entries"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		out := []any{}
		for _, e := range body.Entries {
			if e["fact"] != "email" {
				json.NewEncoder(w).Encode(map[string]any{"ok": false, "reason": "UNKNOWN_FACT", "fact": e["fact"]})
				return
			}
			out = append(out, map[string]any{"facts": []string{"bafkreiemail"}, "disclose": []string{"v1"}, "maxAgeDays": 365})
		}
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "credentials": out})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestMintBuildsAV2RequestAndTakeIsSingleUse(t *testing.T) {
	var hits atomic.Int32
	var down atomic.Bool
	idp := fakeIdP(t, "", time.Now().Unix()+86400, &hits, &down)
	store := newPresentationRequestStore(newClientBindingCache(idp.URL, "cli_test", "secret"), fakeSidecar(t).URL)
	request, err := store.mint("http://localhost:4005", signInFacts)
	if err != nil {
		t.Fatal(err)
	}
	if request["v"] != 2 || request["origin"] != "http://localhost:4005" {
		t.Fatalf("request = %v", request)
	}
	if client, _ := request["client"].(map[string]any); client["id"] != "cli_test" {
		t.Fatalf("client = %v", request["client"])
	}
	if creds, _ := request["credentials"].([]any); len(creds) != 1 {
		t.Fatalf("credentials = %v", request["credentials"])
	}
	nonce, _ := request["nonce"].(string)
	if len(nonce) < 22 {
		t.Fatalf("nonce %q", nonce)
	}
	if store.take(nonce) == nil || store.take(nonce) != nil {
		t.Fatal("take must return the request exactly once")
	}
	identityOnly, err := store.mint("http://localhost:4005", nil)
	if err != nil {
		t.Fatal(err)
	}
	if creds, _ := identityOnly["credentials"].([]any); creds == nil || len(creds) != 0 {
		t.Fatalf("identity-only credentials = %#v", identityOnly["credentials"])
	}
}

func TestMintUnknownFactIsFactDefinitionsUnavailable(t *testing.T) {
	var hits atomic.Int32
	var down atomic.Bool
	idp := fakeIdP(t, "", time.Now().Unix()+86400, &hits, &down)
	store := newPresentationRequestStore(newClientBindingCache(idp.URL, "cli_test", "secret"), fakeSidecar(t).URL)
	_, err := store.mint("http://localhost:4005", []map[string]any{{"fact": "shoe_size"}})
	var unavailable *signInUnavailable
	if !errors.As(err, &unavailable) || unavailable.Code != "fact_definitions_unavailable" {
		t.Fatalf("err = %v", err)
	}
}
