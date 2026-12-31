// Direct sign-in for a Go relying party.
//
// A direct sign-in is an anonymous-credential PRESENTATION: the user's
// One extension proves in zero knowledge that it holds credentials
// Ultidem issued, bound to this site's origin, to a server-minted single-use
// nonce and to the exact request, and discloses only what the request asked
// for. The subject this site receives is a pseudonym for this app's OAuth
// CLIENT (`sub = "nym_…"`) — the same value the OAuth redirect flow yields,
// different for each registered client.
//
// What is this file's job (the relying party's):
//
//   - mint the presentation request ("v": 2) — this site's
//     origin, its CLIENT BINDING (a JWS the IdP signs listing this client's
//     origins, fetched with the client credentials: clientBindingCache), a
//     fresh nonce, and the request entries for the facts it asks for — and
//     keep its OWN copy (presentationRequestStore);
//   - consume that copy exactly once when the presentation comes back;
//   - hand (request, presentation, origin) to the verifier and key the
//     session on the `sub` it returns.
//
// The local sidecar uses the Node SDK for both steps. POST /entries maps
// fact names to signed slots. POST /verify checks the proofs against the
// saved request and trusted issuer keys. Keep the sidecar private.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Wire-contract ceiling for a presentation body (64 KB) plus envelope slack.
const presentationBodyLimit = 80 * 1024

// What the direct sign-in asks for beyond the (implicit) identity credential.
// `identity:core` is always proven and never listed. Facts are named by their
// published definition's `name` and value names; the sidecar's /entries turns
// them into the wire form (fact IDs + slot names). `disclose: []` would prove
// a verified email exists without learning it; `maxAgeDays` also discloses
// the month the address was verified and bounds its age. An age threshold is
// {"fact":"age","disclose":["over_18"]}, a citizenship
// {"fact":"citizen_gb","disclose":["citizen"]}.
var signInFacts = []map[string]any{
	{"fact": "email", "disclose": []string{"email"}, "maxAgeDays": 365},
}

// The presentation request wire version this file mints.
const presentationVersion = 2

// signInUnavailable means a request could not be minted. Code is the JSON
// error to answer with a 503: client_binding_unavailable or
// fact_definitions_unavailable.
type signInUnavailable struct {
	Code   string
	Detail string
	Reason string
}

func (e *signInUnavailable) Error() string { return e.Code + ": " + e.Detail }

var loopbackHosts = map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}

// canonicalOrigin returns scheme://host[:port], lowercased, no path, no
// credentials — the origin each proof is bound to. It must byte-match
// the page's window.location.origin.
//
// https, or http ONLY for loopback (localhost, 127.0.0.1, [::1]) and *.onion:
// the same rule as the SDK's canonicalOrigin and the IdP's
// origin policy. Ultidem mints no pseudonym for
// http://app.example.com, so a site configured that way must fail HERE, at
// startup, rather than at its users' first sign-in.
func canonicalOrigin(baseURL string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("APP_BASE_URL is not an origin: %s", baseURL)
	}
	// Hostname() strips the brackets from an IPv6 literal, so the loopback
	// comparison sees the bare form.
	host := strings.ToLower(u.Hostname())
	if u.Scheme == "http" && !loopbackHosts[host] && !strings.HasSuffix(host, ".onion") {
		return "", fmt.Errorf(
			"APP_BASE_URL must be https; http is accepted only for loopback and .onion: %s", baseURL)
	}
	if strings.Contains(host, ":") { // an origin puts the brackets back
		host = "[" + host + "]"
	}
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") || port == "" {
		return u.Scheme + "://" + host, nil
	}
	return u.Scheme + "://" + host + ":" + port, nil
}

// errPresentationTooLarge is returned by readLimitedBody when the body runs
// past the ceiling.
var errPresentationTooLarge = errors.New("presentation body exceeds the ceiling")

// readLimitedBody reads at most limit bytes from r, returning
// errPresentationTooLarge at the first byte past it.
//
// The ceiling has to be enforced on the bytes actually READ: Content-Length is
// attacker-authored and a chunked body has none, so trusting the header bounds
// nothing, and io.ReadAll followed by a length check has already spent the
// memory the ceiling exists to protect. This is the shape every other example
// in this repo mirrors.
func readLimitedBody(r io.Reader, limit int64) ([]byte, error) {
	// One byte past the budget: reading it is what proves the body is over.
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errPresentationTooLarge
	}
	return body, nil
}

// mintNonce returns a ≥128-bit, printable-ASCII, single-use nonce
// (43 chars base64url).
func mintNonce() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the platform CSPRNG failing is not recoverable
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// clientBindingCache holds this app's client binding, the request's `client`
// member.
//
// Subjects are keyed on the OAuth client, not the origin, so the request names
// the client, and the extension refuses a client whose binding — a JWS the IdP
// signs listing the client's origins — does not list the page's origin.
// Fetched from {issuer}/api/oauth/client-binding with the client credentials
// (HTTP Basic, like the token endpoint) and cached until an hour before it
// expires. A refresh that fails keeps serving the cached binding while it is
// still valid. The signature is checked by the extension and the verifier;
// here it is only decoded, to read `exp` and to catch a misconfigured issuer
// at the first sign-in.
type clientBindingCache struct {
	issuer, clientID, clientSecret string
	httpClient                     *http.Client

	mu        sync.Mutex
	cached    map[string]any
	expiresAt int64
}

func newClientBindingCache(issuer, clientID, clientSecret string) *clientBindingCache {
	return &clientBindingCache{
		issuer:       strings.TrimRight(issuer, "/"),
		clientID:     clientID,
		clientSecret: clientSecret,
		httpClient:   &http.Client{Timeout: 10 * time.Second},
	}
}

// client returns {"issuer", "id", "binding"}.
func (c *clientBindingCache) client() (map[string]any, error) {
	now := time.Now().Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cached != nil && c.expiresAt-3600 > now {
		return c.cached, nil
	}
	client, exp, err := c.load()
	if err != nil {
		if c.cached != nil && c.expiresAt-60 > now {
			return c.cached, nil
		}
		return nil, err
	}
	c.cached, c.expiresAt = client, exp
	return client, nil
}

func (c *clientBindingCache) load() (map[string]any, int64, error) {
	unavailable := func(detail string) error {
		return &signInUnavailable{Code: "client_binding_unavailable", Detail: detail}
	}
	req, err := http.NewRequest(http.MethodGet, c.issuer+"/api/oauth/client-binding", nil)
	if err != nil {
		return nil, 0, unavailable(err.Error())
	}
	req.SetBasicAuth(c.clientID, c.clientSecret)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, unavailable(err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, unavailable(fmt.Sprintf("client binding fetch failed (HTTP %d)", resp.StatusCode))
	}
	var body struct {
		Binding string `json:"binding"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&body); err != nil {
		return nil, 0, unavailable("client binding response is not JSON")
	}
	payload, ok := decodeBindingPayload(body.Binding)
	if !ok || payload.Sub != c.clientID || payload.Exp == 0 {
		return nil, 0, unavailable("client binding invalid")
	}
	if payload.Iss != c.issuer {
		return nil, 0, unavailable(fmt.Sprintf(
			"client binding names issuer %s, expected %s — check ULTIDEM_ISSUER_URI", payload.Iss, c.issuer))
	}
	return map[string]any{"issuer": c.issuer, "id": c.clientID, "binding": body.Binding}, payload.Exp, nil
}

type bindingPayload struct {
	Iss string `json:"iss"`
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
}

// decodeBindingPayload reads a compact JWS's payload WITHOUT verifying it.
func decodeBindingPayload(binding string) (bindingPayload, bool) {
	var p bindingPayload
	parts := strings.Split(binding, ".")
	if len(parts) != 3 {
		return p, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(raw, &p) != nil {
		return p, false
	}
	return p, true
}

// requestEntries returns the `credentials` of a request, from fact names:
// POST /entries to the sidecar, which resolves each name against the
// published definitions (each rehashed to its ID).
func requestEntries(verifierURL string, facts []map[string]any) ([]any, error) {
	unavailable := func(detail string) error {
		return &signInUnavailable{Code: "fact_definitions_unavailable", Detail: detail}
	}
	payload, err := json.Marshal(map[string]any{"entries": facts})
	if err != nil {
		return nil, unavailable(err.Error())
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(strings.TrimRight(verifierURL, "/")+"/entries", "application/json", bytes.NewReader(payload))
	if err != nil {
		return nil, unavailable("verifier sidecar unreachable")
	}
	defer resp.Body.Close()
	var body struct {
		OK          bool   `json:"ok"`
		Reason      string `json:"reason"`
		Fact        string `json:"fact"`
		Credentials []any  `json:"credentials"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&body) != nil {
		return nil, unavailable(fmt.Sprintf("verifier sidecar answered HTTP %d", resp.StatusCode))
	}
	if !body.OK || body.Credentials == nil {
		return nil, &signInUnavailable{Code: "fact_definitions_unavailable", Reason: body.Reason,
			Detail: strings.TrimSpace(body.Reason + " " + body.Fact)}
	}
	return body.Credentials, nil
}

// presentationRequestStore holds pending presentation requests keyed by
// nonce. One entry per sign-in attempt, taken (deleted) exactly once at
// verification — that single removal is what makes a replay find nothing.
// In-memory store for this demonstration. Production uses a shared store with rate limits.
type presentationRequestStore struct {
	bindings    *clientBindingCache
	verifierURL string

	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]requestEntry
}

type requestEntry struct {
	request   map[string]any
	expiresAt time.Time
}

func newPresentationRequestStore(bindings *clientBindingCache, verifierURL string) *presentationRequestStore {
	return &presentationRequestStore{
		bindings: bindings, verifierURL: verifierURL,
		ttl: 5 * time.Minute, entries: map[string]requestEntry{},
	}
}

// mint builds and remembers a request for origin asking for facts
// (signInFacts shape; nil for identity only). A *signInUnavailable error means
// the client binding or the fact definitions cannot be had — answer 503,
// never a request the extension refuses.
func (s *presentationRequestStore) mint(origin string, facts []map[string]any) (map[string]any, error) {
	request, err := s.build(origin, facts)
	if err != nil {
		return nil, err
	}
	nonce := request["nonce"].(string)
	s.mu.Lock()
	defer s.mu.Unlock()
	// The global store holds 128 requests and evicts the oldest.
	// In production, add a rate limit per client.
	makeRoom(s.entries, 128, func(v requestEntry) time.Time { return v.expiresAt })
	s.entries[nonce] = requestEntry{request: request, expiresAt: time.Now().Add(s.ttl)}
	return request, nil
}

// Age requests live only in the signed-in session.
func (s *presentationRequestStore) build(origin string, facts []map[string]any) (map[string]any, error) {
	client, err := s.bindings.client()
	if err != nil {
		return nil, err
	}
	credentials := []any{}
	if len(facts) > 0 {
		if credentials, err = requestEntries(s.verifierURL, facts); err != nil {
			return nil, err
		}
	}
	nonce := mintNonce()
	request := map[string]any{
		"v": presentationVersion, "origin": origin, "client": client,
		"nonce": nonce, "credentials": credentials,
	}
	return request, nil
}

// take returns the stored request for nonce and forgets it; nil if unknown,
// already used, or expired.
func (s *presentationRequestStore) take(nonce string) map[string]any {
	if nonce == "" {
		return nil
	}
	s.mu.Lock()
	entry, ok := s.entries[nonce]
	delete(s.entries, nonce)
	s.mu.Unlock()
	if !ok || !entry.expiresAt.After(time.Now()) {
		return nil
	}
	return entry.request
}

// verifyResult is what verifyPresentation returns: the sidecar's result.
type verifyResult struct {
	OK        bool   `json:"ok"`
	Reason    string `json:"reason"`
	Sub       string `json:"sub"`
	Assurance any    `json:"assurance"`
	// Email is the `email` fact's disclosed value, or "".
	Email string `json:"email"`
	// Credentials carry each fact's definition `name` and `label` and its
	// disclosed values keyed by value name (`email`, `over_18`).
	Credentials []map[string]any `json:"credentials"`
	// Omitted lists requested entries (each as its accept-set of fact IDs)
	// with NO proof in the presentation: the user declined them or does not
	// hold them, indistinguishable by design. Not a failure — but anything
	// that depended on a requested credential MUST check this list (or
	// Credentials) before granting it.
	Omitted [][]string `json:"omitted"`
}

// verifyPresentation verifies one presentation against the request THIS
// server minted for it. It POSTs {request, presentation, origin} to the
// verifier sidecar, which runs @ultidem/sdk's verifySignInPresentation.
// Reason codes are the SDK's stable ones (log them; show the user one generic
// failure). Any transport failure is VERIFIER_UNAVAILABLE — fail closed,
// never accept a sign-in the verifier did not confirm.
func verifyPresentation(verifierURL string, request map[string]any, presentation json.RawMessage, origin string) verifyResult {
	body, err := json.Marshal(map[string]any{
		"request":      request,
		"presentation": presentation,
		"origin":       origin,
	})
	if err != nil {
		return verifyResult{OK: false, Reason: "VERIFIER_UNAVAILABLE"}
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(strings.TrimRight(verifierURL, "/")+"/verify", "application/json", bytes.NewReader(body))
	if err != nil {
		return verifyResult{OK: false, Reason: "VERIFIER_UNAVAILABLE"}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return verifyResult{OK: false, Reason: "VERIFIER_UNAVAILABLE"}
	}
	var result verifyResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return verifyResult{OK: false, Reason: "VERIFIER_UNAVAILABLE"}
	}
	if !result.OK {
		if result.Reason == "" {
			result.Reason = "INVALID_PROOF"
		}
		return result
	}
	if result.Sub == "" {
		return verifyResult{OK: false, Reason: "INVALID_PROOF"}
	}
	if result.Omitted == nil {
		result.Omitted = [][]string{}
	}
	if result.Credentials == nil {
		result.Credentials = []map[string]any{}
	}
	return result
}

// --- ID tokens: verification via the sidecar ---------------------------------

// tokenResult is the sidecar's /token verdict.
type tokenResult struct {
	OK     bool           `json:"ok"`
	Reason string         `json:"reason,omitempty"`
	Claims map[string]any `json:"claims,omitempty"`
}

// verifyToken checks one of the IdP's tokens through the sidecar's /token.
// Ultidem signs them with ML-DSA-87 (`alg: "ML-DSA-87"`) and nothing
// classical beside it, which go-oidc does not verify; the sidecar checks the
// signature against the IdP's JWKS with @ultidem/sdk, and the issuer,
// audience and expiry. typ is "JWT" for an id_token; nonce, when not empty,
// is the nonce the authorization request carried, which the id_token must
// repeat. Any transport failure is VERIFIER_UNAVAILABLE: fail closed.
func verifyToken(verifierURL, token, audience, nonce, typ string) tokenResult {
	if token == "" {
		return tokenResult{Reason: "TOKEN_MALFORMED"}
	}
	request := map[string]any{"token": token, "audience": audience, "typ": typ}
	if nonce != "" {
		request["nonce"] = nonce
	}
	body, err := json.Marshal(request)
	if err != nil {
		return tokenResult{Reason: "VERIFIER_UNAVAILABLE"}
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(strings.TrimRight(verifierURL, "/")+"/token", "application/json", bytes.NewReader(body))
	if err != nil {
		return tokenResult{Reason: "VERIFIER_UNAVAILABLE"}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return tokenResult{Reason: "VERIFIER_UNAVAILABLE"}
	}
	var result tokenResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return tokenResult{Reason: "VERIFIER_UNAVAILABLE"}
	}
	if !result.OK || result.Claims == nil {
		if result.Reason == "" {
			result.Reason = "TOKEN_SIGNATURE_INVALID"
		}
		return tokenResult{Reason: result.Reason}
	}
	return result
}
