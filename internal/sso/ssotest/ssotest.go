// Package ssotest is a fake OpenID Connect provider, for tests: discovery,
// keys, a token endpoint that checks the client and PKCE, and Authorize,
// which does what a provider's sign-in page would.
package ssotest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
)

// IdP is the fake provider. Set Claims to change what its next ID tokens
// say.
type IdP struct {
	URL          string
	ClientID     string
	ClientSecret string

	key *rsa.PrivateKey
	srv *httptest.Server

	mu sync.Mutex
	// Claims are added to (or, with a nil value, taken out of) the ID
	// token's: iss, aud, sub, exp, iat, nonce, email and email_verified.
	Claims map[string]any
	codes  map[string]grant
	// Exchanges counts the codes exchanged.
	Exchanges int
}

type grant struct {
	challenge, nonce, redirect string
	claims                     map[string]any
}

// New starts a fake provider for client id with secret.
func New(t testing.TB, id, secret string) *IdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &IdP{ClientID: id, ClientSecret: secret, key: key, codes: map[string]grant{}, Claims: map[string]any{}}
	o := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: key.Public(), KeyID: "k1", Algorithm: oidc.RS256}}}
	mux := http.NewServeMux()
	mux.Handle("/.well-known/openid-configuration", o)
	mux.Handle("/keys", o)
	mux.HandleFunc("/token", idp.token)
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	o.SetIssuer(idp.srv.URL)
	idp.URL = idp.srv.URL
	return idp
}

// Authorize is the provider's sign-in page for authURL, signing in as
// email (account sub): the URL the browser is sent back to.
func (idp *IdP) Authorize(t testing.TB, authURL, sub, email string) string {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("client_id") != idp.ClientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") == "" || q.Get("nonce") == "" || q.Get("state") == "" || !strings.Contains(q.Get("scope"), "openid") {
		t.Fatalf("authorize request: %s", authURL)
	}
	claims := map[string]any{"sub": sub, "email": email, "email_verified": true}
	idp.mu.Lock()
	for k, v := range idp.Claims {
		claims[k] = v
	}
	code := fmt.Sprintf("code-%d-%s", len(idp.codes), base64.RawURLEncoding.EncodeToString([]byte(sub)))
	idp.codes[code] = grant{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), redirect: q.Get("redirect_uri"), claims: claims}
	idp.mu.Unlock()
	back, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		t.Fatal(err)
	}
	bq := back.Query()
	bq.Set("code", code)
	bq.Set("state", q.Get("state"))
	back.RawQuery = bq.Encode()
	return back.String()
}

func (idp *IdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.Method != http.MethodPost {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != idp.ClientID || secret != idp.ClientSecret {
		writeErr(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	idp.mu.Lock()
	g, ok := idp.codes[r.PostForm.Get("code")]
	delete(idp.codes, r.PostForm.Get("code"))
	idp.Exchanges++
	idp.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != g.redirect ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		writeErr(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	now := time.Now()
	claims := map[string]any{"iss": idp.URL, "aud": idp.ClientID, "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "nonce": g.nonce}
	for k, v := range g.claims {
		if v == nil {
			delete(claims, k)
			continue
		}
		claims[k] = v
	}
	b, _ := json.Marshal(claims)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"access_token": "at", "token_type": "Bearer", "expires_in": 300,
		"id_token": oidctest.SignIDToken(idp.key, "k1", oidc.RS256, string(b)),
	})
}

func writeErr(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": code})
}

// Set sets claim to v in the next ID tokens (nil takes it out).
func (idp *IdP) Set(claim string, v any) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	idp.Claims[claim] = v
}

// Reset takes the claims Set added away.
func (idp *IdP) Reset() {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	idp.Claims = map[string]any{}
}
