package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The two rules this example hand-ports from @ultidem/sdk rather than
// delegating to the verifier sidecar: the canonical-origin rule and the
// presentation-body ceiling.

func TestCanonicalOriginAcceptsHTTPS(t *testing.T) {
	for input, want := range map[string]string{
		"https://App.Example.com/x":     "https://app.example.com",
		"https://app.example.com:443/":  "https://app.example.com",
		"https://app.example.com:8443":  "https://app.example.com:8443",
		"http://localhost:4005":         "http://localhost:4005",
		"http://127.0.0.1:4005":         "http://127.0.0.1:4005",
		"http://[::1]:4005":             "http://[::1]:4005",
		"http://localhost:80":           "http://localhost",
		"http://abcdefghij234567.onion": "http://abcdefghij234567.onion",
	} {
		got, err := canonicalOrigin(input)
		if err != nil {
			t.Errorf("canonicalOrigin(%q) errored: %v", input, err)
			continue
		}
		if got != want {
			t.Errorf("canonicalOrigin(%q) = %q, want %q", input, got, want)
		}
	}
}

// Plain http anywhere but loopback and .onion earns no Ultidem pseudonym, so a
// site configured that way must fail at startup, not at the first sign-in.
func TestCanonicalOriginRejectsInsecureAndNonOrigins(t *testing.T) {
	for _, bad := range []string{
		"http://app.example.com",
		"http://app.example.com:4005",
		"http://192.168.1.10:4005",
		"http://onion", // ".onion" is a suffix rule, not a substring one
		"http://evil.example/.onion",
		"ftp://app.example.com",
		"https://user:pw@app.example.com",
		"not a url",
		"",
	} {
		if got, err := canonicalOrigin(bad); err == nil {
			t.Errorf("canonicalOrigin(%q) = %q, want an error", bad, got)
		}
	}
}

// shortReader hands back short reads, the way a socket does — so the limit
// cannot quietly depend on one read returning the whole body.
type shortReader struct {
	data     []byte
	chunk    int
	consumed int
}

func (r *shortReader) Read(p []byte) (int, error) {
	if r.consumed >= len(r.data) {
		return 0, io.EOF
	}
	n := len(p)
	if n > r.chunk {
		n = r.chunk
	}
	if n > len(r.data)-r.consumed {
		n = len(r.data) - r.consumed
	}
	copy(p, r.data[r.consumed:r.consumed+n])
	r.consumed += n
	return n, nil
}

// The ceiling is enforced on the bytes actually READ: Content-Length is
// attacker-authored and a chunked body has none, so neither bounds what the
// process buffers.
func TestReadLimitedBody(t *testing.T) {
	body := []byte(`{"nonce":"abc"}`)
	got, err := readLimitedBody(bytes.NewReader(body), 1024)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("under the limit: got %q, %v", got, err)
	}

	got, err = readLimitedBody(bytes.NewReader(nil), 1024)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty body: got %q, %v", got, err)
	}

	exact := []byte(strings.Repeat("x", 1024))
	if got, err = readLimitedBody(bytes.NewReader(exact), 1024); err != nil || !bytes.Equal(got, exact) {
		t.Fatalf("exactly the limit: got %d bytes, %v", len(got), err)
	}
	if got, err = readLimitedBody(&shortReader{data: exact, chunk: 7}, 1024); err != nil || !bytes.Equal(got, exact) {
		t.Fatalf("exactly the limit, short reads: got %d bytes, %v", len(got), err)
	}

	over := []byte(strings.Repeat("x", 1025))
	if _, err = readLimitedBody(bytes.NewReader(over), 1024); !errors.Is(err, errPresentationTooLarge) {
		t.Fatalf("one byte over: want errPresentationTooLarge, got %v", err)
	}
	if _, err = readLimitedBody(&shortReader{data: over, chunk: 7}, 1024); !errors.Is(err, errPresentationTooLarge) {
		t.Fatalf("one byte over, short reads: want errPresentationTooLarge, got %v", err)
	}
}

func TestReadLimitedBodyNeverBuffersPastTheLimit(t *testing.T) {
	// A 10 MB body against a 1 KB ceiling: what matters is that the reader
	// stops, rather than materialising 10 MB and measuring it afterwards.
	r := &shortReader{data: []byte(strings.Repeat("x", 10*1024*1024)), chunk: 4096}
	if _, err := readLimitedBody(r, 1024); !errors.Is(err, errPresentationTooLarge) {
		t.Fatalf("want errPresentationTooLarge, got %v", err)
	}
	if r.consumed > 1024+4096 {
		t.Errorf("consumed %d bytes for a 1024-byte ceiling", r.consumed)
	}
}

func TestPresentationBodyLimitIsTheWireContractCeiling(t *testing.T) {
	if presentationBodyLimit != 80*1024 {
		t.Fatalf("presentationBodyLimit = %d, want %d", presentationBodyLimit, 80*1024)
	}
	over := strings.Repeat("x", presentationBodyLimit+1)
	if _, err := readLimitedBody(strings.NewReader(over), presentationBodyLimit); !errors.Is(err, errPresentationTooLarge) {
		t.Fatalf("want errPresentationTooLarge, got %v", err)
	}
}

// The ID token: the sidecar's /token verdict passes through, and anything it
// does not confirm (a refusal, no answer, no token) fails closed.
func TestVerifyTokenPassesTheSidecarVerdictThrough(t *testing.T) {
	var got map[string]any
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		if got["token"] == "es256.token.sig" {
			_, _ = w.Write([]byte(`{"ok":false,"reason":"TOKEN_ALG_UNSUPPORTED"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"claims":{"sub":"nym_x"}}`))
	}))
	defer sidecar.Close()

	ok := verifyToken(sidecar.URL, "h.p.s", "cli", "", "JWT")
	if !ok.OK || ok.Claims["sub"] != "nym_x" || asString(got["audience"]) != "cli" || asString(got["typ"]) != "JWT" {
		t.Fatalf("accepted token: %+v, sent %+v", ok, got)
	}
	refused := verifyToken(sidecar.URL, "es256.token.sig", "cli", "", "JWT")
	if refused.OK || refused.Reason != "TOKEN_ALG_UNSUPPORTED" || refused.Claims != nil {
		t.Fatalf("ES256 token: %+v", refused)
	}
	if down := verifyToken("http://127.0.0.1:9", "h.p.s", "cli", "", "JWT"); down.OK || down.Reason != "VERIFIER_UNAVAILABLE" {
		t.Fatalf("no sidecar: %+v", down)
	}
	if empty := verifyToken(sidecar.URL, "", "cli", "", "JWT"); empty.OK {
		t.Fatalf("empty token accepted: %+v", empty)
	}
}

func asString(v any) string { s, _ := v.(string); return s }

func TestUserInfoSubject(t *testing.T) {
	claims := map[string]any{"sub": "123"}
	for _, sub := range []any{nil, "", 123, "other", "123"} {
		if validUserInfo(map[string]any{"sub": sub}, claims) != (sub == "123") {
			t.Errorf("unexpected UserInfo verdict for sub %#v", sub)
		}
	}
}
