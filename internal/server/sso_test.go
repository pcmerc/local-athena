package server

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/sso"
	"github.com/pcmerc/local-athena/internal/sso/ssotest"
	"github.com/pcmerc/local-athena/internal/team"
)

// ssoFixture is the team fixture with single sign-on: dave signs in as
// dave@example.com, and alice, who had a link, now signs in too.
type ssoFixture struct {
	*teamFixture
	idp *ssotest.IdP
}

func newSSOFixture(t *testing.T) *ssoFixture {
	t.Helper()
	idp := ssotest.New(t, "local-athena", "s3cret")
	f := newTeamFixtureWith(t, func(f *teamFixture) {
		p, err := sso.New(sso.Config{Issuer: idp.URL, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret, RedirectURL: f.teamURL + "/sso/callback"})
		if err != nil {
			t.Fatal(err)
		}
		f.s.SSO = p
		if _, _, err := f.s.Team.Add("dave", []string{team.SQL}, "dave@example.com"); err != nil {
			t.Fatal(err)
		}
	})
	return &ssoFixture{f, idp}
}

// browser is a browser of its own: cookies, and no following redirects.
func (f *ssoFixture) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Transport: f.client.Transport, Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// signIn signs in as email (account sub) in b: the session token, or ""
// and the page that said why not.
func (f *ssoFixture) signIn(t *testing.T, b *http.Client, sub, email string) (string, int, string) {
	t.Helper()
	res, err := b.Get(f.teamURL + "/sso/login")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("login: %d", res.StatusCode)
	}
	back := f.idp.Authorize(t, res.Header.Get("Location"), sub, email)
	return f.finish(t, b, back)
}

func (f *ssoFixture) finish(t *testing.T, b *http.Client, back string) (string, int, string) {
	t.Helper()
	res, err := b.Get(back)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode == http.StatusSeeOther {
		loc := res.Header.Get("Location")
		tok, ok := strings.CutPrefix(loc, "/#token=")
		if !ok {
			t.Fatalf("sent to %s", loc)
		}
		return tok, res.StatusCode, ""
	}
	return "", res.StatusCode, string(body)
}

func TestSSOSignIn(t *testing.T) {
	f := newSSOFixture(t)
	// The login's cookie is the sign-in's alone.
	b := f.browser()
	res, err := b.Get(f.teamURL + "/sso/login")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	c := res.Header.Get("Set-Cookie")
	for _, want := range []string{ssoCookie + "=", "Path=/sso/", "Max-Age=600", "HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(c, want) {
			t.Errorf("cookie %q lacks %s", c, want)
		}
	}
	auth, _ := url.Parse(res.Header.Get("Location"))
	if !strings.HasPrefix(auth.String(), f.idp.URL) || auth.Query().Get("redirect_uri") != f.teamURL+"/sso/callback" {
		t.Errorf("sent to %s", auth)
	}

	tok, code, page := f.signIn(t, f.browser(), "u-dave", "Dave@Example.com")
	if tok == "" {
		t.Fatalf("dave not signed in: %d %s", code, page)
	}
	code, out := f.do(t, f.teamURL, "GET", "/api/info", tok, "")
	me, _ := out["me"].(map[string]any)
	if code != 200 || me["name"] != "dave" || me["email"] != "dave@example.com" {
		t.Fatalf("info: %d %v", code, out)
	}
	// Dave's right, and only his.
	if code, _ := f.do(t, f.teamURL, "POST", "/api/query", tok, `{"sql":"SELECT 1"}`); code != 200 {
		t.Errorf("dave's SQL: %d", code)
	}
	if code, out := f.do(t, f.teamURL, "POST", "/api/events", tok, `{"action":"add","text":"x"}`); code != 403 || out["kind"] != "forbidden" {
		t.Errorf("dave added a note: %d %v", code, out)
	}
	// Not on the owner's address.
	if code, out := f.do(t, f.owner, "GET", "/api/info", tok, ""); code != 403 || out["kind"] != "token" {
		t.Errorf("a session on the owner's address: %d %v", code, out)
	}
	// Rights changed: at once.
	if _, err := f.s.Team.SetRights("dave", nil); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.do(t, f.teamURL, "POST", "/api/query", tok, `{"sql":"SELECT 1"}`); code != 403 {
		t.Errorf("dave's SQL after his right was taken: %d", code)
	}
	// Revoked: at once, and the page is told to sign in.
	if _, err := f.s.Team.Revoke("dave"); err != nil {
		t.Fatal(err)
	}
	if code, out := f.do(t, f.teamURL, "GET", "/api/info", tok, ""); code != 403 || out["kind"] != "sso" || !strings.Contains(out["error"].(string), "sign-in has ended") {
		t.Errorf("revoked: %d %v", code, out)
	}
	if tok, code, page := f.signIn(t, f.browser(), "u-dave", "dave@example.com"); tok != "" || code != 403 || !strings.Contains(page, "isn&#39;t on the team list") {
		t.Errorf("revoked dave signed in: %d %s", code, page)
	}

	// No token, or a bad one: sign in.
	if code, out := f.do(t, f.teamURL, "GET", "/api/info", "", ""); code != 403 || out["kind"] != "sso" {
		t.Errorf("no token: %d %v", code, out)
	}
	// alice's link stops working once she signs in as an address.
	if _, _, err := f.s.Team.SetEmail("alice", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.do(t, f.teamURL, "GET", "/api/info", f.alice, ""); code != 403 {
		t.Errorf("alice's old link: %d", code)
	}
	atok, _, page := f.signIn(t, f.browser(), "u-alice", "alice@example.com")
	if atok == "" {
		t.Fatalf("alice: %s", page)
	}
	// Another account with her address (re-issued, say) can't.
	if tok, code, page := f.signIn(t, f.browser(), "u-mallory", "alice@example.com"); tok != "" || code != 403 || !strings.Contains(page, "Another account signed in as alice@example.com") {
		t.Errorf("another account as alice: %d %s", code, page)
	}
	// Signing out ends the session.
	if code, _ := f.do(t, f.teamURL, "POST", "/api/signout", atok, ""); code != 200 {
		t.Errorf("sign out: %d", code)
	}
	if code, out := f.do(t, f.teamURL, "GET", "/api/info", atok, ""); code != 403 || out["kind"] != "sso" || !strings.Contains(out["error"].(string), "sign-in has ended") {
		t.Errorf("after signing out: %d %v", code, out)
	}
	// bob, with a link, has no session to end.
	if code, _ := f.do(t, f.teamURL, "POST", "/api/signout", f.bob, ""); code != 400 {
		t.Errorf("bob signed out: %d", code)
	}

	// Unverified, or not on the team.
	f.idp.Set("email_verified", false)
	if tok, code, page := f.signIn(t, f.browser(), "u-alice", "alice@example.com"); tok != "" || code != 403 || !strings.Contains(page, "verified") {
		t.Errorf("unverified: %d %s", code, page)
	}
	f.idp.Reset()
	if tok, code, page := f.signIn(t, f.browser(), "u-eve", "eve@example.com"); tok != "" || code != 403 || !strings.Contains(page, "eve@example.com isn&#39;t on the team list") {
		t.Errorf("eve: %d %s", code, page)
	}
	// Finished in another browser (the code stolen from the address
	// bar): no cookie, no sign-in.
	b1 := f.browser()
	res, _ = b1.Get(f.teamURL + "/sso/login")
	res.Body.Close()
	back := f.idp.Authorize(t, res.Header.Get("Location"), "u-alice", "alice@example.com")
	if tok, code, page := f.finish(t, f.browser(), back); tok != "" || code != 403 || !strings.Contains(page, "wasn&#39;t started in this browser") {
		t.Errorf("another browser: %d %s", code, page)
	}
	// The provider said no.
	if tok, code, page := f.finish(t, f.browser(), f.teamURL+"/sso/callback?error=access_denied&error_description=%3Cscript%3Ex%3C%2Fscript%3E"); tok != "" || code != 403 ||
		strings.Contains(page, "<script>") || !strings.Contains(page, "access_denied") {
		t.Errorf("provider's error: %d %s", code, page)
	}
	// Each went to the access log.
	list, _, err := team.ReadLog(f.teamDir, nil, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	var notes []string
	for _, e := range list {
		if e.Path == "/sso/callback" {
			notes = append(notes, e.Who+": "+e.Note)
		}
	}
	all := strings.Join(notes, "\n")
	for _, want := range []string{"dave: signed in as dave@example.com", ": sign-in as dave@example.com: not on the team", "alice: signed in as alice@example.com",
		"from another account (" + f.idp.URL + " u-mallory)", "sign-in failed: the identity provider doesn't say", "eve@example.com: not on the team",
		"wasn't started in this browser", "refused by the identity provider: access_denied"} {
		if !strings.Contains(all, want) {
			t.Errorf("access log lacks %q:\n%s", want, all)
		}
	}
}

// The owner adds someone who signs in, or changes an address, in the Team
// dialog; with single sign-on off, an address is refused.
func TestSSOTeamDialog(t *testing.T) {
	f := newSSOFixture(t)
	code, out := f.do(t, f.owner, "POST", "/api/team", f.s.currentToken(), `{"action":"add","name":"erin","can":["notes"],"email":"Erin@Example.com"}`)
	p, _ := out["person"].(map[string]any)
	if code != 200 || p["email"] != "erin@example.com" || out["link"] != nil {
		t.Errorf("add erin: %d %v", code, out)
	}
	if code, out := f.do(t, f.owner, "POST", "/api/team", f.s.currentToken(), `{"action":"add","name":"erin2","email":"erin@example.com"}`); code != 409 {
		t.Errorf("a second erin@: %d %v", code, out)
	}
	code, out = f.do(t, f.owner, "POST", "/api/team", f.s.currentToken(), `{"action":"email","name":"erin","email":""}`)
	if link, _ := out["link"].(string); code != 200 || !strings.Contains(link, "#token=") {
		t.Errorf("erin's address taken off: %d %v", code, out)
	}
	code, out = f.do(t, f.owner, "GET", "/api/team", f.s.currentToken(), "")
	si, _ := out["sso"].(map[string]any)
	if code != 200 || si["issuer"] != f.idp.URL || si["redirect_url"] != f.teamURL+"/sso/callback" {
		t.Errorf("team info: %d %v", code, out["sso"])
	}

	g := newTeamFixture(t)
	if code, out := g.do(t, g.owner, "POST", "/api/team", g.s.currentToken(), `{"action":"add","name":"erin","email":"erin@example.com"}`); code != 400 ||
		!strings.Contains(out["error"].(string), "single sign-on is off") {
		t.Errorf("an address without single sign-on: %d %v", code, out)
	}
	// Without it there are no sign-in pages.
	res, err := g.client.Get(g.teamURL + "/sso/login")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Errorf("/sso/login without single sign-on: %d", res.StatusCode)
	}
}
