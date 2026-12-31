// Ultidem resource server — Go + cloudflare/circl.
//
// Verifies `Authorization: Bearer <access_token>` locally: the ML-DSA-87
// signature (`alg: "ML-DSA-87"`) against the provider JWKS (its
// `kty: "AKP"` keys, cached for ten minutes and refetched once on an unknown
// kid), issuer, and expiry. Any other `alg` is refused. No per-request calls
// to Ultidem.
//
// ML-DSA-87 is FIPS 204; circl's mldsa87 verifies it (pure ML-DSA, empty
// context), so this needs no JOSE library.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const algMLDSA87 = "ML-DSA-87"

func main() {
	audience := strings.TrimSpace(os.Getenv("ULTIDEM_AUDIENCE"))
	if audience == "" {
		log.Fatal("Set ULTIDEM_AUDIENCE to the expected client ID")
	}
	issuer := os.Getenv("ULTIDEM_ISSUER_URI")
	if issuer == "" {
		issuer = "https://oauth.ultidem.com"
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "4016"
	}
	var discovery struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := getJSON(issuer+"/.well-known/openid-configuration", &discovery); err != nil || discovery.Issuer != issuer || discovery.JWKSURI == "" {
		log.Fatalf("OIDC discovery failed: %v", err)
	}
	keys := &keySet{uri: discovery.JWKSURI}

	// verifyBearer verifies the request's bearer token and returns its claims.

	verifyBearer := func(r *http.Request) (map[string]any, error) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			return nil, errMissingToken
		}
		return verifyToken(strings.TrimSpace(auth[7:]), issuer, audience, keys, time.Now())
	}

	http.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		claims, err := verifyBearer(r)
		if err != nil {
			writeTokenError(w, err)
			return
		}
		log.Printf("verified token for sub=%v", claims["sub"])
		json.NewEncoder(w).Encode(map[string]any{"verified": true, "claims": claims})
	})

	log.Printf("One resource server (go): http://localhost:%s/api/me", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}

// keySet is the provider's ML-DSA-87 keys by kid. Entries of any other kty
// or alg are not candidates.
type keySet struct {
	uri                    string
	mu                     sync.Mutex
	keys                   map[string]*mldsa87.PublicKey
	fetchedAt, lastAttempt time.Time
}

func (s *keySet) get(kid string) (*mldsa87.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.fetchedAt) > 10*time.Minute || s.keys[kid] == nil {
		if time.Since(s.lastAttempt) < 30*time.Second {
			if s.lastAttempt.After(s.fetchedAt) {
				return nil, errKeysUnavailable
			}
			return nil, errors.New("unknown kid")
		}
		s.lastAttempt = time.Now()
		if err := s.load(); err != nil {
			return nil, err
		}
	}
	if key := s.keys[kid]; key != nil {
		return key, nil
	}
	return nil, errors.New("unknown kid")
}

func (s *keySet) load() error {
	var jwks struct {
		Keys []struct {
			Kty  string  `json:"kty"`
			Alg  string  `json:"alg"`
			Kid  string  `json:"kid"`
			Pub  string  `json:"pub"`
			Priv *string `json:"priv"`
		} `json:"keys"`
	}
	if err := getJSON(s.uri, &jwks); err != nil || jwks.Keys == nil {
		return errKeysUnavailable
	}
	keys := map[string]*mldsa87.PublicKey{}
	for _, k := range jwks.Keys {
		if k.Kty != "AKP" || k.Alg != algMLDSA87 || k.Kid == "" || k.Priv != nil {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.Pub)
		if err != nil || len(raw) != mldsa87.PublicKeySize {
			continue
		}
		var pk mldsa87.PublicKey
		if pk.UnmarshalBinary(raw) != nil {
			continue
		}
		keys[k.Kid] = &pk
	}
	s.keys, s.fetchedAt = keys, time.Now()
	return nil
}

// verifyToken checks a compact JWS: alg ML-DSA-87 and nothing else, a kid in
// the set, the signature over "<header>.<payload>", the issuer and expiry.
func verifyToken(token, issuer, audience string, keys *keySet, now time.Time) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > 32*1024 {
		return nil, errors.New("malformed token")
	}
	var header struct {
		Typ string `json:"typ"`
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if decodeSegment(parts[0], &header) != nil {
		return nil, errors.New("malformed header")
	}
	if header.Typ != "at+jwt" || header.Kid == "" {
		return nil, errors.New("wrong token type or key")
	}
	if header.Alg != algMLDSA87 {
		return nil, errors.New("alg " + header.Alg + " is not accepted")
	}
	key, err := keys.get(header.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != mldsa87.SignatureSize ||
		!mldsa87.Verify(key, []byte(parts[0]+"."+parts[1]), nil, sig) {
		return nil, errors.New("bad signature")
	}
	var claims map[string]any
	if decodeSegment(parts[1], &claims) != nil {
		return nil, errors.New("malformed payload")
	}
	if azp, ok := claims["azp"]; claims["aud"] != audience || (ok && azp != audience) {
		return nil, errors.New("wrong audience")
	}
	if claims["iss"] != issuer {
		return nil, errors.New("wrong issuer")
	}
	exp, ok := claims["exp"].(float64)
	if !ok || float64(now.Unix()) >= exp {
		return nil, errors.New("expired")
	}
	return claims, nil
}

func decodeSegment(segment string, into any) error {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

func getJSON(url string, into any) error {
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(url + ": " + resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(into)
}

var (
	errMissingToken    = errors.New("missing bearer token")
	errKeysUnavailable = errors.New("keys unavailable")
)

func writeTokenError(w http.ResponseWriter, err error) {
	if err == errKeysUnavailable {
		w.WriteHeader(http.StatusServiceUnavailable)
		json.NewEncoder(w).Encode(map[string]string{"error": "temporarily_unavailable"})
		return
	}
	if err == errMissingToken {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"error": "missing bearer token"})
		return
	}
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	w.WriteHeader(http.StatusUnauthorized)
	json.NewEncoder(w).Encode(map[string]string{
		"error": "invalid_token",
	})
}
