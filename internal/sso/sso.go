// Package sso signs teammates in with OpenID Connect (Okta, Microsoft
// Entra ID, Google, or any other provider that speaks it), for team mode.
//
// It is the authorization code flow with PKCE (S256), a state bound to a
// cookie in the browser that started it, and a nonce in the ID token. A
// login can be finished once, within ten minutes, by the browser that
// started it. The ID token is checked by github.com/coreos/go-oidc: its
// signature against the provider's published keys (asymmetric algorithms
// only), its issuer, audience and expiry; then its nonce, its authorized
// party when it has more than one audience, and that the provider says
// the email address is verified. Who the address is, and what they may
// do, is the team list's to say.
package sso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Config is how to reach the identity provider.
type Config struct {
	// Issuer is the provider's issuer URL, as its discovery document
	// (Issuer + "/.well-known/openid-configuration") names it: say,
	// https://example.okta.com, https://login.microsoftonline.com/TENANT/v2.0
	// or https://accounts.google.com.
	Issuer   string
	ClientID string
	// ClientSecret may be "" for a public client (PKCE alone).
	ClientSecret string
	// RedirectURL is where the provider sends the browser back to: the
	// team address's /sso/callback, registered with the provider.
	RedirectURL string
	// VerifiedClaim is the ID token's claim that must be true for its
	// email to count; "" for email_verified. Microsoft Entra ID has none
	// by that name: there, its optional claim xms_edov.
	VerifiedClaim string
	// HTTPClient talks to the provider (nil: one with timeouts).
	HTTPClient *http.Client
	// Now is the time (nil: time.Now), for tests.
	Now func() time.Time
}

// Identity is who signed in, as the provider says.
type Identity struct {
	Email string // lower case
	// Subject is the provider's issuer, a space, and its own name for
	// the account (the ID token's sub), which stays the same when the
	// address changes.
	Subject string
	Name    string // the name the provider gives, if any
	// Back is what Begin was given: where the browser was.
	Back string
}

const (
	// LoginTimeout is how long a login may take, from the sign-in button
	// to coming back.
	LoginTimeout = 10 * time.Minute
	// maxPending is the most logins under way at once; the oldest give
	// way to new ones.
	maxPending = 1000
)

// signingAlgs are the ID token signatures taken: the asymmetric ones, so
// a token can't be signed with what's public.
var signingAlgs = []string{oidc.RS256, oidc.RS384, oidc.RS512, oidc.ES256, oidc.ES384, oidc.ES512, oidc.PS256, oidc.PS384, oidc.PS512, oidc.EdDSA}

// Provider is a configured identity provider. Its discovery document is
// fetched at the first login, and again after a failure.
type Provider struct {
	cfg    Config
	claim  string
	client *http.Client
	now    func() time.Time

	mu       sync.Mutex
	prov     *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config
	failed   time.Time // when discovery last failed
	pending  map[string]pending
}

// pending is a login under way, by its state.
type pending struct {
	verifier string // PKCE
	nonce    string
	back     string
	started  time.Time
}

// New checks cfg and makes its provider; nothing is fetched yet.
func New(cfg Config) (*Provider, error) {
	iss, err := url.Parse(cfg.Issuer)
	if err != nil || iss.Host == "" || iss.User != nil || iss.RawQuery != "" || iss.Fragment != "" {
		return nil, errors.New("--sso-issuer: give the identity provider's issuer URL, such as https://example.okta.com")
	}
	if iss.Scheme != "https" && !(iss.Scheme == "http" && loopback(iss.Hostname())) {
		return nil, errors.New("--sso-issuer must be an https:// URL")
	}
	// Entra ID's multi-tenant issuers would let any tenant's users in, as
	// any address their own tenant gives them.
	if strings.HasSuffix(strings.ToLower(iss.Hostname()), "login.microsoftonline.com") {
		switch strings.ToLower(strings.SplitN(strings.TrimPrefix(iss.Path, "/"), "/", 2)[0]) {
		case "common", "organizations", "consumers", "":
			return nil, errors.New("--sso-issuer: give your own tenant's issuer, https://login.microsoftonline.com/TENANT-ID/v2.0; the multi-tenant common, organizations and consumers endpoints would let any tenant sign in")
		}
	}
	if strings.TrimSpace(cfg.ClientID) == "" || len(cfg.ClientID) > 512 {
		return nil, errors.New("--sso-client-id: give the client (application) ID the identity provider gave local-athena")
	}
	red, err := url.Parse(cfg.RedirectURL)
	if err != nil || red.Scheme != "https" || red.Host == "" || red.User != nil || red.Fragment != "" {
		return nil, errors.New("the sign-in's redirect URL must be an https:// URL: the team address, or --sso-url")
	}
	p := &Provider{cfg: cfg, claim: cfg.VerifiedClaim, client: cfg.HTTPClient, now: cfg.Now, pending: map[string]pending{}}
	if p.claim == "" {
		p.claim = "email_verified"
	}
	if p.client == nil {
		p.client = &http.Client{Timeout: 15 * time.Second}
	}
	if p.now == nil {
		p.now = time.Now
	}
	return p, nil
}

// Issuer is the provider's issuer URL.
func (p *Provider) Issuer() string { return p.cfg.Issuer }

// RedirectURL is where the provider sends the browser back to.
func (p *Provider) RedirectURL() string { return p.cfg.RedirectURL }

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// setup fetches the provider's discovery document, if it hasn't been.
// p.mu is held.
func (p *Provider) setup(ctx context.Context) error {
	if p.prov != nil {
		return nil
	}
	if !p.failed.IsZero() && p.now().Sub(p.failed) < 10*time.Second {
		return errors.New("the identity provider couldn't be reached a moment ago; try again shortly")
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, p.client), 20*time.Second)
	defer cancel()
	prov, err := oidc.NewProvider(ctx, p.cfg.Issuer)
	if err != nil {
		p.failed = p.now()
		return fmt.Errorf("cannot read the identity provider's configuration from %s: %w", p.cfg.Issuer, err)
	}
	ep := prov.Endpoint()
	for _, u := range []string{ep.AuthURL, ep.TokenURL} {
		if pu, err := url.Parse(u); err != nil || pu.Scheme != "https" && !(pu.Scheme == "http" && loopback(pu.Hostname())) {
			p.failed = p.now()
			return fmt.Errorf("the identity provider's configuration names an endpoint that isn't https: %q", u)
		}
	}
	p.prov = prov
	p.verifier = prov.VerifierContext(oidc.ClientContext(context.Background(), p.client), &oidc.Config{
		ClientID: p.cfg.ClientID, SupportedSigningAlgs: signingAlgs, Now: p.now,
	})
	p.oauth = &oauth2.Config{
		ClientID: p.cfg.ClientID, ClientSecret: p.cfg.ClientSecret, Endpoint: ep,
		RedirectURL: p.cfg.RedirectURL, Scopes: []string{oidc.ScopeOpenID, "email", "profile"},
	}
	return nil
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func key(state string) string {
	sum := sha256.Sum256([]byte(state))
	return string(sum[:])
}

// Begin starts a login: the state to keep in the browser's cookie, and
// where to send the browser. back is kept, in memory, for Finish to give
// back: the provider isn't told.
func (p *Provider) Begin(ctx context.Context, back string) (state, authURL string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.setup(ctx); err != nil {
		return "", "", err
	}
	now := p.now()
	for k, l := range p.pending {
		if now.Sub(l.started) > LoginTimeout {
			delete(p.pending, k)
		}
	}
	for len(p.pending) >= maxPending {
		var oldest string
		var at time.Time
		for k, l := range p.pending {
			if oldest == "" || l.started.Before(at) {
				oldest, at = k, l.started
			}
		}
		delete(p.pending, oldest)
	}
	state = random()
	l := pending{verifier: oauth2.GenerateVerifier(), nonce: random(), back: back, started: now}
	p.pending[key(state)] = l
	return state, p.oauth.AuthCodeURL(state, oidc.Nonce(l.nonce), oauth2.S256ChallengeOption(l.verifier)), nil
}

// Error is a sign-in that didn't work, in words for the person trying.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func refuse(format string, a ...any) error { return &Error{fmt.Sprintf(format, a...)} }

// Finish ends the login whose state came back (state) and that the
// browser's cookie names (cookieState), with the code the provider gave:
// who signed in.
func (p *Provider) Finish(ctx context.Context, state, cookieState, code string) (Identity, error) {
	if state == "" || cookieState == "" || subtle.ConstantTimeCompare([]byte(state), []byte(cookieState)) != 1 {
		return Identity{}, refuse("this sign-in wasn't started in this browser, or it took too long: start again")
	}
	p.mu.Lock()
	l, ok := p.pending[key(state)]
	delete(p.pending, key(state)) // once only
	oauth, verifier := p.oauth, p.verifier
	p.mu.Unlock()
	if !ok || p.now().Sub(l.started) > LoginTimeout {
		return Identity{}, refuse("this sign-in has run out, or was finished already: start again")
	}
	if code == "" || len(code) > 4096 {
		return Identity{}, refuse("the identity provider sent no code back")
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, p.client), 20*time.Second)
	defer cancel()
	tok, err := oauth.Exchange(ctx, code, oauth2.VerifierOption(l.verifier))
	if err != nil {
		return Identity{}, fmt.Errorf("the identity provider didn't take the sign-in's code: %w", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return Identity{}, errors.New("the identity provider sent no ID token: is openid among the app's scopes?")
	}
	id, err := verifier.Verify(ctx, raw)
	if err != nil {
		return Identity{}, fmt.Errorf("the identity provider's ID token doesn't check out: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(l.nonce)) != 1 {
		return Identity{}, errors.New("the ID token isn't for this sign-in (its nonce differs)")
	}
	var claims map[string]json.RawMessage
	if err := id.Claims(&claims); err != nil {
		return Identity{}, fmt.Errorf("cannot read the ID token: %w", err)
	}
	str := func(name string) string {
		var s string
		if json.Unmarshal(claims[name], &s) != nil {
			return ""
		}
		return s
	}
	// With more than one audience, the token must have been issued to us.
	if len(id.Audience) > 1 && str("azp") != p.cfg.ClientID {
		return Identity{}, errors.New("the ID token was issued to another application")
	}
	if id.Subject == "" {
		return Identity{}, errors.New("the ID token names no account (sub)")
	}
	email := strings.ToLower(strings.TrimSpace(str("email")))
	if email == "" {
		return Identity{}, refuse("the identity provider didn't say your email address: the app needs the email scope (or claim)")
	}
	if !verified(claims[p.claim]) {
		return Identity{}, refuse("the identity provider doesn't say that %s is verified (%s), so it can't be used to sign in", email, p.claim)
	}
	return Identity{Email: email, Subject: id.Issuer + " " + id.Subject, Name: str("name"), Back: l.back}, nil
}

// verified reads a claim that says whether the email is verified: true,
// or "true" as some providers write it.
func verified(raw json.RawMessage) bool {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b
	}
	var s string
	return json.Unmarshal(raw, &s) == nil && strings.EqualFold(s, "true")
}

// Pending is how many logins are under way, for tests.
func (p *Provider) Pending() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.pending)
}

// Sessions are teammates signed in: a session's token goes to the page
// as a link's would, and only its hash is kept, in memory. Each lasts
// SessionLife; a restart ends them all.
type Sessions struct {
	mu   sync.Mutex
	m    map[string]entry
	now  func() time.Time
	life time.Duration
}

// entry is a session as kept: over once it was ended before its time.
// An ended or expired one is kept for EndedFor after, so a page that
// still has its token is told it ended (not that the token is a guess).
type entry struct {
	Session
	over bool
}

// Session is who signed in, and when it ends.
type Session struct {
	Name    string // their name on the team list
	Email   string
	Subject string
	Ends    time.Time
}

const (
	// SessionLife is how long a sign-in lasts.
	SessionLife = 12 * time.Hour
	// EndedFor is how long an ended sign-in is remembered as ended.
	EndedFor    = time.Hour
	maxSessions = 10000
)

// NewSessions makes an empty set of sessions; now may be nil.
func NewSessions(now func() time.Time) *Sessions {
	if now == nil {
		now = time.Now
	}
	return &Sessions{m: map[string]entry{}, now: now, life: SessionLife}
}

// live: e still stands at now.
func (e entry) live(now time.Time) bool { return !e.over && now.Before(e.Ends) }

// Start makes a session for s and returns its token.
func (ss *Sessions) Start(s Session) string {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	now := ss.now()
	for k, v := range ss.m {
		if !now.Before(v.Ends.Add(EndedFor)) {
			delete(ss.m, k)
		}
	}
	for len(ss.m) >= maxSessions {
		// Ended ones go first, then the oldest.
		var oldest string
		var at time.Time
		for k, v := range ss.m {
			t := v.Ends
			if !v.live(now) {
				t = time.Time{}
			}
			if oldest == "" || t.Before(at) {
				oldest, at = k, t
			}
		}
		delete(ss.m, oldest)
	}
	tok := random()
	s.Ends = now.Add(ss.life)
	ss.m[key(tok)] = entry{Session: s}
	return tok
}

// Get is the session whose token tok is; ended says one was there but
// ran out or was ended.
func (ss *Sessions) Get(tok string) (s Session, ok, ended bool) {
	if tok == "" {
		return Session{}, false, false
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	e, found := ss.m[key(tok)]
	switch now := ss.now(); {
	case !found:
		return Session{}, false, false
	case e.live(now):
		return e.Session, true, false
	case now.Before(e.Ends.Add(EndedFor)):
		return Session{}, false, true
	}
	delete(ss.m, key(tok))
	return Session{}, false, false
}

// end marks e ended, now: its Ends becomes now, if that is sooner.
func (ss *Sessions) end(k string, e entry) {
	if !e.over {
		if now := ss.now(); now.Before(e.Ends) {
			e.Ends = now
		}
		e.over = true
		ss.m[k] = e
	}
}

// End ends the session whose token tok is.
func (ss *Sessions) End(tok string) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if e, ok := ss.m[key(tok)]; ok {
		ss.end(key(tok), e)
	}
}

// EndFor ends every session of the person called name.
func (ss *Sessions) EndFor(name string) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	for k, v := range ss.m {
		if strings.EqualFold(v.Name, name) {
			ss.end(k, v)
		}
	}
}

// Count is how many sessions stand.
func (ss *Sessions) Count() int {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	n, now := 0, ss.now()
	for _, v := range ss.m {
		if v.live(now) {
			n++
		}
	}
	return n
}
