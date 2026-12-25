package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/sealed"
)

func testPageKey(who string) ([]byte, error) {
	return sealed.Derive(strings.Repeat("k", 32), "page "+who)
}

func (f *teamFixture) text(t *testing.T, url string) string {
	t.Helper()
	res, err := f.client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 {
		t.Fatalf("%s: %d", url, res.StatusCode)
	}
	return string(b)
}

// The page is told that what it keeps is encrypted before it does anything,
// and the key is for whoever has a link, each their own.
func TestPageKey(t *testing.T) {
	plain := newTeamFixture(t)
	if got := plain.text(t, plain.owner+"/"); strings.Contains(got, "data-keep") {
		t.Error("the page is told to encrypt without a key")
	}
	if code, _ := plain.do(t, plain.owner, "GET", "/api/page-key", plain.s.Token, ""); code != 404 {
		t.Errorf("a key without one: %d", code)
	}
	header := func(f *teamFixture, url string) string {
		t.Helper()
		res, err := f.client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.Header.Get("X-Local-Athena-Keep")
	}
	if got := header(plain, plain.owner+"/api/status"); got != "" {
		t.Errorf("an answer says %q", got)
	}

	f := newTeamFixtureWith(t, func(f *teamFixture) { f.s.PageKey = testPageKey })
	for _, base := range []string{f.owner, f.teamURL} {
		for _, page := range []string{"/", "/index.html"} {
			// The page has \r\n where git checks it out so, on Windows.
			got := strings.ReplaceAll(f.text(t, base+page), "\r\n", "\n")
			if !strings.HasPrefix(got, "<!DOCTYPE html>\n<html lang=\"en\" data-keep=\"sealed\">\n") {
				t.Errorf("%s%s isn't told to encrypt: %.80q", base, page, got)
			}
		}
	}
	for _, url := range []string{f.owner + "/api/status", f.teamURL + "/api/info"} {
		if got := header(f, url); got != "sealed" {
			t.Errorf("%s says %q", url, got)
		}
	}
	seen := map[string]string{}
	for who, c := range map[string]struct{ base, token string }{
		"owner": {f.owner, f.s.Token}, "alice": {f.teamURL, f.alice}, "bob": {f.teamURL, f.bob},
	} {
		_, out := f.do(t, c.base, "GET", "/api/page-key", c.token, "")
		key, _ := out["key"].(string)
		if b, err := base64.StdEncoding.DecodeString(key); err != nil || len(b) != 32 {
			t.Errorf("%s: %q, %v", who, key, err)
		}
		if other := seen[key]; other != "" {
			t.Errorf("%s and %s have one key", who, other)
		}
		seen[key] = who
		if _, again := f.do(t, c.base, "GET", "/api/page-key", c.token, ""); again["key"] != key {
			t.Errorf("%s: another key the second time", who)
		}
	}
	for _, c := range []struct{ base, token string }{
		{f.owner, ""}, {f.owner, "wrongwrongwrongwrong"}, {f.owner, f.alice}, {f.teamURL, ""}, {f.teamURL, "wrongwrongwrongwrong"}, {f.teamURL, f.s.Token},
	} {
		if code, out := f.do(t, c.base, "GET", "/api/page-key", c.token, ""); code != 403 || out["key"] != nil {
			t.Errorf("%s with %q: %d %v", c.base, c.token, code, out)
		}
	}
	// A revoked link gets none.
	if _, err := f.s.Team.Revoke("alice"); err != nil {
		t.Fatal(err)
	}
	if code, out := f.do(t, f.teamURL, "GET", "/api/page-key", f.alice, ""); code != 403 || out["key"] != nil {
		t.Errorf("revoked: %d %v", code, out)
	}
}

// The page reads the mark that the server gives it.
func TestPageKeepMark(t *testing.T) {
	js, err := static.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	name, value, _ := strings.Cut(strings.TrimSpace(keepMark), "=")
	want := "document.documentElement.dataset." + strings.TrimPrefix(name, "data-") + " === " + value
	if !strings.Contains(string(js), want) {
		t.Errorf("app.js lacks %s", want)
	}
	if want := fmt.Sprintf("res.headers.get(%q) === \"sealed\"", keepHeader); !strings.Contains(string(js), want) {
		t.Errorf("app.js lacks %s", want)
	}
	// Nothing but the store touches what the browser keeps, or it would be
	// kept as it is.
	rest := string(js)
	from, to := strings.Index(rest, "const store = SEALED"), strings.Index(rest, "async function loadAgain()")
	if from < 0 || to < from {
		t.Fatal("no store in app.js")
	}
	rest = rest[:from] + rest[to:]
	keeps := regexp.MustCompile(`(local|session)Storage(\.\w|\[)|indexedDB|document\.cookie|caches\.`)
	for _, l := range strings.Split(rest, "\n") {
		if keeps.MatchString(l) && !strings.Contains(l, "TOKEN_KEY") {
			t.Errorf("outside the store: %s", strings.TrimSpace(l))
		}
	}
}

func TestCleanBack(t *testing.T) {
	for _, ok := range []string{"#dashboard", "#dashboard&table=alb_logs&path=/patients/%2A%20x&mark=2026-12-02T14:00Z~v1", "#trace&id=Root=1-abc", "#client&ip=2001:db8::1",
		"#report=incident-alb_logs-x.html", "#reports", "#sql"} {
		if cleanBack(ok) != ok {
			t.Errorf("%s: refused", ok)
		}
	}
	for _, bad := range []string{"", "#", "dashboard", "#evil", "#dashboardx", "#sql&token=abcdefghijklmnop", "https://evil.example/#sql", "#sql&a=\r\nSet-Cookie: x=1", "#sql&\"><script>",
		"#sql&a=é", "#sql&" + strings.Repeat("a", maxBack)} {
		if got := cleanBack(bad); got != "" {
			t.Errorf("%.40q: %q", bad, got)
		}
	}
}

// A page that can't keep the link it was opened with has it back after
// signing in, and neither the provider nor the access log is told.
func TestSSOBack(t *testing.T) {
	f := newSSOFixture(t)
	f.s.PageKey = testPageKey
	link := "#dashboard&table=alb_logs&path=/patients/jane-doe"
	signIn := func(back string) string {
		t.Helper()
		b := f.browser()
		body, _ := json.Marshal(map[string]string{"back": back})
		res, err := b.Post(f.teamURL+"/sso/login", "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out map[string]string
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil || res.StatusCode != 200 {
			t.Fatalf("%d %v %v", res.StatusCode, out, err)
		}
		if c := res.Header.Get("Set-Cookie"); !strings.Contains(c, "HttpOnly") || strings.Contains(c, "jane") {
			t.Errorf("cookie: %s", c)
		}
		if !strings.HasPrefix(out["url"], f.idp.URL) || strings.Contains(out["url"], "jane") {
			t.Errorf("sent to %s", out["url"])
		}
		res, err = b.Get(f.idp.Authorize(t, out["url"], "u-dave", "dave@example.com"))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("callback: %d", res.StatusCode)
		}
		tok, rest, _ := strings.Cut(strings.TrimPrefix(res.Header.Get("Location"), "/#token="), "&")
		if code, out := f.do(t, f.teamURL, "GET", "/api/info", tok, ""); code != 200 {
			t.Errorf("the token isn't taken: %d %v", code, out)
		}
		return rest
	}
	if got := signIn(link); "#"+got != link {
		t.Errorf("back at %q", got)
	}
	for _, bad := range []string{"", "https://evil.example/", "#sql&token=abcdefghijklmnopqrst"} {
		if got := signIn(bad); got != "" {
			t.Errorf("%q: back at %q", bad, got)
		}
	}
	logged, err := filepath.Glob(filepath.Join(f.teamDir, "*"))
	if err != nil || len(logged) == 0 {
		t.Fatal(logged, err)
	}
	for _, p := range logged {
		if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), "jane-doe") {
			t.Errorf("%s has the link", p)
		}
	}
	// Not without single sign-on, nor on the owner's address.
	if code, _ := f.do(t, f.owner, "POST", "/sso/login", "", `{}`); code == 200 {
		t.Error("a sign-in on the owner's address")
	}
	if res, err := f.browser().Post(f.teamURL+"/sso/login", "application/json", strings.NewReader(`{`)); err != nil || res.StatusCode != 400 {
		t.Errorf("half a request: %v %v", res, err)
	}
}
