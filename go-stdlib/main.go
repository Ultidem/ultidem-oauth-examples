// Sign in with One — Go stdlib + coreos/go-oidc + x/oauth2.
//
// Flow: /login builds an authorization URL (PKCE S256) and redirects the user
// to Ultidem; the user approves the request with their One browser
// extension (or phone via QR); Ultidem redirects back to /callback with a
// code; we exchange it, have the verifier sidecar check the ML-DSA-87 ID
// token against the provider JWKS (go-oidc does not verify ML-DSA), log the
// subject and display the claims on /profile.
//
// This example also demonstrates a SECOND sign-in path: direct browser-
// extension sign-in, with local verification and no redirect. This server mints a presentation request (a single-use nonce, this
// app's client binding, and the facts it wants to see), the extension answers
// with an anonymous-credential PRESENTATION — zero-knowledge proofs bound to
// this origin and that exact request — and the ../verifier-sidecar process
// checks the proofs with @ultidem/sdk. What comes back is the user's
// pseudonym for this app's client as `sub` (`nym_…`), identical to the OAuth
// one. See /signin/request,
// /signin/verify, verify.go and extension-signin.js.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

//go:embed extension-signin.js
var extensionSigninJS []byte

//go:embed one-signin.css
var oneSigninCSS []byte

// The button's Redirect/Inline switch: @ultidem/sdk/button in one script.
//
//go:embed one-signin-inline.js
var oneSigninInlineJS []byte

type signIn struct {
	age      *ageSession
	expires  time.Time
	IDClaims map[string]any
	Userinfo map[string]any
}

// Demo-grade in-memory "session" store keyed by a random cookie value.
// Use a real session library in production.
var (
	mu       sync.Mutex
	pending  = map[string]authRequest{} // sign-in cookie -> the authorization request it started
	sessions = map[string]signIn{}      // session cookie -> claims
)

// What /login sent, kept until /callback under a cookie only this browser
// holds: a callback is accepted only in the browser that started it.
type authRequest struct {
	expires                    time.Time
	state, pkceVerifier, nonce string
}

func validUserInfo(userinfo, idClaims map[string]any) bool {
	sub, _ := userinfo["sub"].(string)
	return sub != "" && sub == idClaims["sub"]
}

// Called under mu. Entries also expire on lookup, even during idle periods.
func makeRoom[T any](store map[string]T, limit int, expires func(T) time.Time) {
	now := time.Now()
	var oldest string
	var first time.Time
	for k, v := range store {
		expiry := expires(v)
		if !expiry.After(now) {
			delete(store, k)
		} else if first.IsZero() || expiry.Before(first) {
			oldest, first = k, expiry
		}
	}
	if len(store) >= limit {
		delete(store, oldest)
	}
}

func main() {
	issuer := getenv("ULTIDEM_ISSUER_URI", "https://oauth.ultidem.com")
	// The provider's origin, for the button's Inline mode (one-signin-inline.js):
	// the sign-in page in the frame is obeyed only when it comes from here.
	issuerURL, err := url.Parse(issuer)
	if err != nil {
		log.Fatalf("ULTIDEM_ISSUER_URI: %v", err)
	}
	issuerOrigin := issuerURL.Scheme + "://" + issuerURL.Host
	appBaseURL := getenv("APP_BASE_URL", "http://localhost:4005")
	port := getenv("PORT", "4005")
	clientID := os.Getenv("ULTIDEM_CLIENT_ID")
	clientSecret := os.Getenv("ULTIDEM_CLIENT_SECRET")
	// The verifier sidecar (../verifier-sidecar): the Node process that runs
	// @ultidem/sdk's verifySignInPresentation for this Go app. Loopback (or the
	// compose-internal hostname) only — it is this app's trust root for the
	// direct sign-in.
	verifierURL := getenv("ULTIDEM_VERIFIER_URL", "http://127.0.0.1:4100")
	if clientID == "" || clientSecret == "" {
		log.Fatal("Set ULTIDEM_CLIENT_ID and ULTIDEM_CLIENT_SECRET (see .env.example).")
	}
	redirectURI := appBaseURL + "/callback"

	// This app's canonical site origin — must byte-match the page's
	// window.location.origin: it must be a client-binding origin, every
	// proof is bound to it, and the extension refuses a request for any other
	// origin.
	appOrigin, err := canonicalOrigin(appBaseURL)
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	// Reads ${issuer}/.well-known/openid-configuration once at startup.
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		log.Fatalf("OIDC discovery failed: %v", err)
	}
	conf := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  redirectURI,
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
	}

	bindings := newClientBindingCache(issuer, clientID, clientSecret)
	requests := newPresentationRequestStore(bindings, verifierURL)
	age := ageRoutes(*conf, requests, appOrigin)
	secure := strings.HasPrefix(appOrigin, "https:")
	http.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := currentSession(r); ok {
			http.Redirect(w, r, "/profile", http.StatusFound)
			return
		}
		writePage(w, `<h1>One + Go</h1>
			<p data-one-signin issuer="`+html.EscapeString(issuerOrigin)+`"><a class="one-signin" href="/login"><span class="one-signin__mark" aria-hidden="true"></span>Sign in with One</a> (standard OIDC redirect)</p>
			<hr>
			<h2>Or: sign in directly with the browser extension</h2>
			<p>No redirect. This server mints a presentation request with a
			single-use nonce; the One extension answers with zero-knowledge
			proofs over the credentials it holds, bound to this origin and that
			request; the verifier sidecar checks them offline. The <code>sub</code>
			is the user's pseudonym for this app — the same one the OAuth flow
			yields, and other apps receive different pseudonyms.</p>
			<button id="ext-signin">Sign in with the One extension</button>
			<p id="ext-status" role="status" aria-live="polite"></p>
			<div id="ext-result" aria-live="polite"></div>
			<script src="/extension-signin.js"></script>
			<script src="/one-signin-inline.js" defer></script>`)
	})

	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		// State, PKCE verifier and nonce must be fresh per authorization
		// request, and tied to this browser (the signin cookie).
		tx := oauth2.GenerateVerifier()
		req := authRequest{expires: time.Now().Add(10 * time.Minute), state: oauth2.GenerateVerifier(), pkceVerifier: oauth2.GenerateVerifier(), nonce: oauth2.GenerateVerifier()}
		mu.Lock()
		makeRoom(pending, 1024, func(v authRequest) time.Time { return v.expires })
		pending[tx] = req
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "signin", Value: tx, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 600, Secure: secure})
		authURL := conf.AuthCodeURL(req.state, oauth2.S256ChallengeOption(req.pkceVerifier), oidc.Nonce(req.nonce))
		http.Redirect(w, r, authURL, http.StatusFound)
	})

	http.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Query().Get("state"), "age.") {
			age(w, r)
			return
		}
		var req authRequest
		ok := false
		if c, err := r.Cookie("signin"); err == nil {
			mu.Lock()
			req, ok = pending[c.Value]
			delete(pending, c.Value)
			mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: "signin", Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure, MaxAge: -1})
		if !ok || time.Now().After(req.expires) || r.URL.Query().Get("state") != req.state {
			http.Error(w, "state mismatch", http.StatusBadRequest)
			return
		}

		if r.URL.Query().Has("error") {
			http.Error(w, "Sign-in declined", http.StatusBadRequest)
			return
		}
		token, err := conf.Exchange(r.Context(), r.URL.Query().Get("code"),
			oauth2.VerifierOption(req.pkceVerifier))
		if err != nil {
			http.Error(w, "token exchange failed", http.StatusBadGateway)
			return
		}

		// The ID token is ML-DSA-87; the sidecar verifies it.
		rawIDToken, _ := token.Extra("id_token").(string)
		checked := verifyToken(verifierURL, rawIDToken, clientID, req.nonce, "JWT")
		if !checked.OK {
			http.Error(w, "ID token verification failed", http.StatusBadGateway)
			return
		}
		idClaims := checked.Claims

		info, err := provider.UserInfo(r.Context(), oauth2.StaticTokenSource(token))
		if err != nil {
			http.Error(w, "userinfo failed", http.StatusBadGateway)
			return
		}
		var userinfo map[string]any
		if err := info.Claims(&userinfo); err != nil {
			http.Error(w, "invalid userinfo", http.StatusBadGateway)
			return
		}

		if !validUserInfo(userinfo, idClaims) {
			http.Error(w, "invalid userinfo", http.StatusBadGateway)
			return
		}

		logUltidemSignIn(idClaims, userinfo)

		cookie := oauth2.GenerateVerifier() // random session ID
		mu.Lock()
		makeRoom(sessions, 1024, func(v signIn) time.Time { return v.expires })
		if old, err := r.Cookie("session"); err == nil {
			delete(sessions, old.Value)
		}
		sessions[cookie] = signIn{age: &ageSession{}, expires: time.Now().Add(time.Hour), IDClaims: idClaims, Userinfo: userinfo}
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "session", Value: cookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure, MaxAge: 3600})
		http.Redirect(w, r, "/profile", http.StatusFound)
	})

	http.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		user, ok := currentSession(r)
		if !ok {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		name := displayName(user.Userinfo)
		email, _ := user.Userinfo["email"].(string)
		sub, _ := user.IDClaims["sub"].(string)
		// An email claim is only ever released from a valid email credential,
		// so its presence IS the verification; there is no email_verified
		// flag. See ../ACCOUNT-VERIFICATION.md.
		emailHTML := ""
		if email != "" {
			emailHTML = "&lt;" + html.EscapeString(email) + "&gt; " +
				`<span style="color:green">(verified by credential)</span>`
		}
		writePage(w, fmt.Sprintf(
			`<h1>Signed in</h1>
			 <p><strong>%s</strong> %s</p>
			 <h2>ID token claims</h2><pre>%s</pre>
			 <h2>Userinfo</h2><pre>%s</pre>
			 <hr>
			 <h2>Same subject, no redirect</h2>
			 <p>Your OAuth <code>sub</code> is <code>%s</code>. Sign in again with
			 the browser extension directly — a fresh presentation, verified
			 offline, bound to this request — and watch
			 the same <code>sub</code> come back. A match is also a live possession
			 proof: the holder of this pseudonym is present right now (the step-up
			 / recovery primitive).</p>
			 <button id="ext-signin" data-oauth-sub="%s">Prove it's the same subject</button>
			 <p id="ext-status" role="status" aria-live="polite"></p>
			 <div id="ext-result" aria-live="polite"></div>
			 <script src="/extension-signin.js"></script>
			 <hr>
			 <one-age></one-age><script src="/age.js"></script>
			 <form action="/logout" method="post"><button>Log out</button></form>`,
			html.EscapeString(name),
			emailHTML,
			html.EscapeString(prettyJSON(user.IDClaims)), html.EscapeString(prettyJSON(user.Userinfo)),
			html.EscapeString(sub), html.EscapeString(sub)))
	})

	http.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			w.WriteHeader(415)
			return
		}
		// Ultidem is sessionless — logout is purely local to this app.
		if c, err := r.Cookie("session"); err == nil {
			mu.Lock()
			delete(sessions, c.Value)
			mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure, MaxAge: -1})
		http.Redirect(w, r, "/", http.StatusFound)
	})

	// The button stylesheet and both scripts are embedded with go:embed.
	http.HandleFunc("/one-signin.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Write(oneSigninCSS)
	})

	http.HandleFunc("/one-signin-inline.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Write(oneSigninInlineJS)
	})

	http.HandleFunc("/extension-signin.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Write(extensionSigninJS)
	})

	// -----------------------------------------------------------------------
	// Direct sign-in via an anonymous-credential PRESENTATION.
	//
	// POST /signin/request mints a v2 presentation request — this site's
	// canonical origin, this app's client binding (fetched from the IdP with
	// the client credentials, cached), a fresh single-use nonce, and the
	// request entries for the facts to ask for (from the sidecar's POST
	// /entries) — and remembers it; 503 when the binding or the fact
	// definitions are unavailable. The extension shows the user one consent row per requested
	// credential, then generates one zero-knowledge proof per credential (plus
	// the mandatory identity proof), each bound to the origin, the nonce and
	// the request hash.
	//
	// POST /signin/verify takes the stored request (consuming the nonce) and
	// hands {request, presentation, origin} to the verifier sidecar, which runs
	// @ultidem/sdk's verifySignInPresentation. What comes back is this app's
	// pseudonym `sub` and the disclosed values (credentials named by fact,
	// values by value name) — a shared email can link accounts.
	//
	// Use JSON and a browser cookie as well as the single-use nonce.
	// -----------------------------------------------------------------------
	validHeaders := func(r *http.Request) bool {
		content, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		return err == nil && content == "application/json"
	}

	http.HandleFunc("POST /signin/request", func(w http.ResponseWriter, r *http.Request) {
		if !validHeaders(r) {
			w.WriteHeader(400)
			return
		}
		raw, err := readLimitedBody(r.Body, presentationBodyLimit)
		var input map[string]any
		if err != nil || json.Unmarshal(raw, &input) != nil || input == nil {
			w.WriteHeader(400)
			return
		}
		// Minted SERVER-side and single-use. A page-built request would prove
		// nothing: the point is that this server knows it asked for this sign-in.
		request, err := requests.mint(appOrigin, signInFacts)
		if err != nil {
			code := "client_binding_unavailable"
			var unavailable *signInUnavailable
			if errors.As(err, &unavailable) {
				code = unavailable.Code
			}
			log.Printf("presentation request not minted: %v", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": code})
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "presentation", Value: request["nonce"].(string), Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure, MaxAge: 300})
		writeJSON(w, http.StatusOK, map[string]any{"request": request})
	})

	http.HandleFunc("POST /signin/verify", func(w http.ResponseWriter, r *http.Request) {
		if !validHeaders(r) {
			w.WriteHeader(400)
			return
		}
		var body *struct {
			Nonce        string          `json:"nonce"`
			Presentation json.RawMessage `json:"presentation"`
		}
		// The wire contract's 64 KB presentation ceiling plus envelope slack,
		// enforced on the bytes actually READ: an oversized body stops the read
		// rather than being buffered and measured afterwards, and never reaches
		// any cryptography.
		raw, err := readLimitedBody(r.Body, presentationBodyLimit)
		if errors.Is(err, errPresentationTooLarge) {
			writeJSON(w, http.StatusOK, map[string]any{"verified": false, "reason": "PRESENTATION_TOO_LARGE"})
			return
		}
		if err != nil || json.Unmarshal(raw, &body) != nil || body == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"verified": false, "reason": "MALFORMED_PRESENTATION"})
			return
		}

		// Consume first: whatever happens next, this nonce is spent.
		cookie, err := r.Cookie("presentation")
		if err != nil || cookie.Value != body.Nonce {
			writeJSON(w, 200, map[string]any{"verified": false, "reason": "NONCE_UNKNOWN_OR_REPLAYED"})
			return
		}
		request := requests.take(body.Nonce)
		if request == nil {
			writeJSON(w, http.StatusOK, map[string]any{"verified": false, "reason": "NONCE_UNKNOWN_OR_REPLAYED"})
			return
		}

		result := verifyPresentation(verifierURL, request, body.Presentation, appOrigin)
		if !result.OK {
			// Stable SDK reason codes — fine to log; keep the user-facing
			// message generic.
			log.Printf("direct sign-in rejected: %s", result.Reason)
			writeJSON(w, http.StatusOK, map[string]any{"verified": false, "reason": result.Reason})
			return
		}

		// `omitted` lists requested entries the user declined or does not hold —
		// indistinguishable by design. Sign-in never depends on them, but
		// anything that DOES (an email-gated feature, an age gate) must check
		// this list (or `credentials`) before proceeding. OK alone is not
		// "everything was proven".

		fmt.Printf("sub: %s\n", result.Sub)
		if os.Getenv("DEBUG_CLAIMS") == "1" {
			fmt.Println(prettyJSON(result.Credentials))
		}
		var email any
		if result.Email != "" {
			email = result.Email
		}
		// This IS a sign-in: an app would mint its session here, keyed on `sub`.
		writeJSON(w, http.StatusOK, map[string]any{
			"verified":    true,
			"sub":         result.Sub,
			"email":       email,
			"credentials": result.Credentials,
			"omitted":     result.Omitted,
		})
	})

	log.Printf("Sign in with One Go example: %s", appBaseURL)
	log.Printf("Registered redirect URI must be: %s", redirectURI)
	log.Printf("Presentation verifier: %s", verifierURL)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}

func currentSession(r *http.Request) (signIn, bool) {
	c, err := r.Cookie("session")
	if err != nil {
		return signIn{}, false
	}
	mu.Lock()
	defer mu.Unlock()
	s, ok := sessions[c.Value]
	return s, ok && time.Now().Before(s.expires)
}

// The `name` claim is optional — compose it from given/family when absent.
func displayName(claims map[string]any) string {
	if name, _ := claims["name"].(string); name != "" {
		return name
	}
	given, _ := claims["given_name"].(string)
	family, _ := claims["family_name"].(string)
	composed := strings.TrimSpace(given + " " + family)
	if composed == "" {
		return "(no name shared)"
	}
	return composed
}

func logUltidemSignIn(idClaims, userinfo map[string]any) {
	shown := func(v any) string {
		if v == nil {
			return "(not shared)"
		}
		return fmt.Sprint(v)
	}
	fmt.Println("================ Sign in with One ================")
	fmt.Printf("sub          : %v\n", idClaims["sub"])
	if os.Getenv("DEBUG_CLAIMS") != "1" {
		return
	}
	fmt.Printf("name         : %s\n", displayName(userinfo))
	fmt.Printf("given_name   : %s\n", shown(userinfo["given_name"]))
	fmt.Printf("family_name  : %s\n", shown(userinfo["family_name"]))
	// An email claim is only ever released from a valid email credential, so
	// its presence is the verification; there is no email_verified flag.
	fmt.Printf("email        : %s\n", shown(userinfo["email"]))
	fmt.Println("--- full ID token claims ---")
	fmt.Println(prettyJSON(idClaims))
	fmt.Println("--- userinfo response ---")
	fmt.Println(prettyJSON(userinfo))
	fmt.Println("=================================================")
}

func prettyJSON(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func writePage(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><title>One Go example</title><link rel="stylesheet" href="/one-signin.css">
<body style="font-family: system-ui; max-width: 40rem; margin: 4rem auto;">%s</body>`, body)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
