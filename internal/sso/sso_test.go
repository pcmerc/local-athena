package sso_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sso"
	"github.com/pcmerc/local-athena/internal/sso/ssotest"
)

const redirect = "https://team.example.com:8643/sso/callback"

func provider(t *testing.T, idp *ssotest.IdP, claim string) *sso.Provider {
	t.Helper()
	p, err := sso.New(sso.Config{Issuer: idp.URL, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret, RedirectURL: redirect, VerifiedClaim: claim})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// login runs a sign-in as email through to its end.
func login(t *testing.T, p *sso.Provider, idp *ssotest.IdP, sub, email string) (sso.Identity, error) {
	t.Helper()
	state, auth, err := p.Begin(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	back, _ := url.Parse(idp.Authorize(t, auth, sub, email))
	if !strings.HasPrefix(back.String(), redirect+"?") {
		t.Fatalf("sent back to %s", back)
	}
	return p.Finish(context.Background(), back.Query().Get("state"), state, back.Query().Get("code"))
}

func TestLogin(t *testing.T) {
	idp := ssotest.New(t, "local-athena", "s3cret")
	p := provider(t, idp, "")
	id, err := login(t, p, idp, "00u1", "Alice@Example.com")
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != "alice@example.com" || id.Subject != idp.URL+" 00u1" {
		t.Errorf("identity %+v", id)
	}
	if p.Pending() != 0 {
		t.Errorf("%d logins still pending", p.Pending())
	}

	refused := func(what string, want string) {
		t.Helper()
		_, err := login(t, p, idp, "00u1", "alice@example.com")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", what, err, want)
		}
		idp.Reset()
	}
	idp.Set("email_verified", false)
	refused("unverified email", "doesn't say that alice@example.com is verified")
	idp.Set("email_verified", "false")
	refused("unverified email, as a string", "is verified")
	idp.Set("email_verified", nil)
	refused("no email_verified", "is verified")
	idp.Set("email", nil)
	refused("no email", "didn't say your email address")
	idp.Set("aud", "another-app")
	refused("another audience", "expected audience")
	idp.Set("aud", []string{"local-athena", "another-app"})
	idp.Set("azp", "another-app")
	refused("issued to another app", "issued to another application")
	idp.Set("iss", "https://evil.example.com")
	refused("another issuer", "different provider")
	idp.Set("nonce", "not-the-nonce")
	refused("another login's nonce", "nonce differs")
	idp.Set("exp", time.Now().Add(-time.Hour).Unix())
	refused("expired", "expired")
	idp.Set("sub", nil)
	refused("no subject", "names no account")

	// Entra ID: verified by its own claim.
	pe := provider(t, idp, "xms_edov")
	idp.Set("email_verified", nil)
	idp.Set("xms_edov", true)
	if _, err := login(t, pe, idp, "oid-1", "alice@example.com"); err != nil {
		t.Errorf("verified by xms_edov: %v", err)
	}
	idp.Reset()
}

func TestLoginState(t *testing.T) {
	idp := ssotest.New(t, "local-athena", "s3cret")
	p := provider(t, idp, "")
	ctx := context.Background()
	state, auth, err := p.Begin(ctx, "#trace&id=x")
	if err != nil {
		t.Fatal(err)
	}
	back, _ := url.Parse(idp.Authorize(t, auth, "00u1", "alice@example.com"))
	code := back.Query().Get("code")
	var se *sso.Error
	// Another browser (no cookie, or another login's) can't finish it.
	if _, err := p.Finish(ctx, state, "", code); !errors.As(err, &se) {
		t.Errorf("no cookie: %v", err)
	}
	other, _, _ := p.Begin(ctx, "")
	if _, err := p.Finish(ctx, state, other, code); !errors.As(err, &se) {
		t.Errorf("another login's cookie: %v", err)
	}
	id, err := p.Finish(ctx, state, state, code)
	if err != nil {
		t.Fatal(err)
	}
	if id.Back != "#trace&id=x" || strings.Contains(auth, "trace") {
		t.Errorf("back at %q; the provider is told: %s", id.Back, auth)
	}
	// Once only.
	if _, err := p.Finish(ctx, state, state, code); !errors.As(err, &se) || !strings.Contains(err.Error(), "finished already") {
		t.Errorf("finished twice: %v", err)
	}
	// A code with the wrong PKCE verifier (another login's) isn't taken.
	s2, auth2, _ := p.Begin(ctx, "")
	back2, _ := url.Parse(idp.Authorize(t, auth2, "00u1", "alice@example.com"))
	if _, err := p.Finish(ctx, other, other, back2.Query().Get("code")); err == nil || !strings.Contains(err.Error(), "didn't take") {
		t.Errorf("code from another login: %v", err)
	}
	_ = s2
	// Too long.
	clock := time.Now()
	pt, _ := sso.New(sso.Config{Issuer: idp.URL, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret, RedirectURL: redirect, Now: func() time.Time { return clock }})
	st, auth3, err := pt.Begin(ctx, "#trace")
	if err != nil {
		t.Fatal(err)
	}
	back3, _ := url.Parse(idp.Authorize(t, auth3, "00u1", "alice@example.com"))
	clock = clock.Add(sso.LoginTimeout + time.Second)
	if _, err := pt.Finish(ctx, st, st, back3.Query().Get("code")); !errors.As(err, &se) || !strings.Contains(err.Error(), "run out") {
		t.Errorf("too long: %v", err)
	}
	// A wrong client secret.
	pw, _ := sso.New(sso.Config{Issuer: idp.URL, ClientID: idp.ClientID, ClientSecret: "wrong", RedirectURL: redirect})
	if _, err := login(t, pw, idp, "00u1", "alice@example.com"); err == nil || !strings.Contains(err.Error(), "didn't take") {
		t.Errorf("wrong secret: %v", err)
	}
}

func TestConfig(t *testing.T) {
	for _, c := range []sso.Config{
		{Issuer: "http://idp.example.com", ClientID: "x", RedirectURL: redirect},
		{Issuer: "https://idp.example.com?x=1", ClientID: "x", RedirectURL: redirect},
		{Issuer: "idp.example.com", ClientID: "x", RedirectURL: redirect},
		{Issuer: "https://idp.example.com", ClientID: "", RedirectURL: redirect},
		{Issuer: "https://idp.example.com", ClientID: "x", RedirectURL: "http://team.example.com/sso/callback"},
		{Issuer: "https://login.microsoftonline.com/common/v2.0", ClientID: "x", RedirectURL: redirect},
		{Issuer: "https://login.microsoftonline.com/Organizations/v2.0", ClientID: "x", RedirectURL: redirect},
	} {
		if _, err := sso.New(c); err == nil {
			t.Errorf("%+v taken", c)
		}
	}
	if _, err := sso.New(sso.Config{Issuer: "https://login.microsoftonline.com/tenant/v2.0", ClientID: "x", RedirectURL: redirect}); err != nil {
		t.Error(err)
	}
}

func TestSessions(t *testing.T) {
	now := time.Now()
	ss := sso.NewSessions(func() time.Time { return now })
	tok := ss.Start(sso.Session{Name: "alice", Email: "alice@example.com"})
	if len(tok) < 40 {
		t.Fatalf("token %q", tok)
	}
	if s, ok, _ := ss.Get(tok); !ok || s.Name != "alice" {
		t.Errorf("get: %+v %v", s, ok)
	}
	if _, ok, exp := ss.Get(tok + "x"); ok || exp {
		t.Error("a wrong token works")
	}
	now = now.Add(sso.SessionLife)
	// Ended, and still said to be, every time, for a while.
	for i := 0; i < 2; i++ {
		if _, ok, ended := ss.Get(tok); ok || !ended {
			t.Errorf("an expired session: %v %v", ok, ended)
		}
	}
	now = now.Add(sso.EndedFor)
	if _, ok, ended := ss.Get(tok); ok || ended {
		t.Errorf("an hour after: %v %v", ok, ended)
	}
	tok = ss.Start(sso.Session{Name: "bob"})
	ss.EndFor("BOB")
	if _, ok, ended := ss.Get(tok); ok || !ended {
		t.Errorf("bob's session after EndFor: %v %v", ok, ended)
	}
	tok = ss.Start(sso.Session{Name: "carol"})
	ss.End(tok)
	if _, ok, ended := ss.Get(tok); ok || !ended {
		t.Errorf("carol's session after End: %v %v", ok, ended)
	}
	if ss.Count() != 0 {
		t.Errorf("%d sessions left", ss.Count())
	}
	// Ending one again changes nothing; it is forgotten an hour on.
	ss.End(tok)
	now = now.Add(sso.EndedFor)
	ss.Start(sso.Session{Name: "dan"})
	if _, ok, ended := ss.Get(tok); ok || ended {
		t.Errorf("carol's an hour on: %v %v", ok, ended)
	}
}
