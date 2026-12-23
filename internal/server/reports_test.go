package server

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/team"
)

func TestReportNames(t *testing.T) {
	for name, want := range map[string]bool{
		"incident-alb_logs-2026-12-19T08-20-2026-12-19T09-21-5xx-over-2.html": true,
		"incident-waf_logs-2026-12-19T08-20-2026-12-19T09-21-alert-1-p95.md":  true,
		"incident-a.html": true,
		"":                false, "incident-.html": false, "incident-..html": false, "incident-a.txt": false, "incident-a.html.exe": false,
		"incident-../x.html": false, "../incident-a.html": false, "incident-a/b.html": false, `incident-a\b.html`: false, "incident-a:b.html": false,
		"incident-a.html\n": false, "Incident-a.html": false, ".incident-a.html": false, "notes.html": false, "incident-é.html": false,
		"incident-" + strings.Repeat("a", 300) + ".html": false,
	} {
		if got := IsReportName(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
}

// A kept report opens for whoever sees the dashboards, on both addresses,
// shown so that nothing in it runs; and nothing else in the folder does.
func TestKeptReports(t *testing.T) {
	dir := t.TempDir()
	const html, md = "incident-alb_logs-a-5xx-over-2.html", "incident-alb_logs-a.md"
	const body = "<!DOCTYPE html><p>caf\u00e9<script>alert(1)</script>"
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(html, body)
	write(md, "# Two")
	write("secret.html", "no")
	write(".local-athena-123", "no")
	if err := os.Mkdir(filepath.Join(dir, "incident-dir.html"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "incident-outside.html")
	if err := os.WriteFile(outside, []byte("no"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		for name, to := range map[string]string{"incident-out.html": outside, "incident-in.html": "secret.html"} {
			if err := os.Symlink(to, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	f := newTeamFixtureWith(t, func(f *teamFixture) { f.s.ReportDir = dir })
	post := func(base, name string, form url.Values) (int, http.Header, string) {
		t.Helper()
		res, err := f.client.PostForm(base+"/api/reports/"+name, form)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, res.Header, string(b)
	}

	for who, c := range map[string]struct{ base, token string }{"owner": {f.owner, f.s.Token}, "alice": {f.teamURL, f.alice}, "bob, who only looks": {f.teamURL, f.bob}} {
		if code, v := f.do(t, c.base, "GET", "/api/reports/"+html, c.token, ""); code != 200 || v["name"] != html || v["size"] != float64(len(body)) || v["at"] == "" {
			t.Errorf("%s: info: %d %v", who, code, v)
		}
		code, h, got := post(c.base, html, url.Values{"token": {c.token}})
		if code != 200 || got != body || h.Get("Content-Type") != "text/html; charset=utf-8" || h.Get("Content-Disposition") != "" {
			t.Errorf("%s: %d %v %q", who, code, h, got)
		}
		csp := h.Get("Content-Security-Policy")
		for _, want := range []string{"sandbox ", "default-src 'none'", "frame-ancestors 'self'", "base-uri 'none'", "form-action 'none'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: no %s in %q", who, want, csp)
			}
		}
		if strings.Contains(csp, "allow-scripts") || strings.Contains(csp, "allow-same-origin") || strings.Contains(csp, "script-src") {
			t.Errorf("%s: %q", who, csp)
		}
		if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "no-store" || h.Get("X-Frame-Options") != "SAMEORIGIN" {
			t.Errorf("%s: %v", who, h)
		}
	}
	if code, h, got := post(f.teamURL, md, url.Values{"token": {f.bob}, "download": {"1"}}); code != 200 || got != "# Two" ||
		h.Get("Content-Type") != "text/plain; charset=utf-8" || h.Get("Content-Disposition") != `attachment; filename="`+md+`"` {
		t.Errorf("download: %d %v %q", code, h, got)
	}

	// Not without a link that works here.
	for name, c := range map[string]struct{ base, token string }{"no token": {f.teamURL, ""}, "a wrong one": {f.teamURL, "nope"}, "the owner's, on the team address": {f.teamURL, f.s.Token},
		"a teammate's, on the owner's": {f.owner, f.alice}} {
		if code, v := f.do(t, c.base, "GET", "/api/reports/"+html, c.token, ""); code != 403 || v["kind"] != "token" {
			t.Errorf("%s: info: %d %v", name, code, v)
		}
		if code, _, got := post(c.base, html, url.Values{"token": {c.token}}); code != 403 || strings.Contains(got, "caf") {
			t.Errorf("%s: %d %q", name, code, got)
		}
	}
	// A token in the address, or a plain GET, shows nothing.
	if code, v := f.do(t, f.teamURL, "GET", "/api/reports/"+html+"?token="+f.alice, "", ""); code != 403 {
		t.Errorf("a token in the address: %d %v", code, v)
	}

	// Nothing but reports, and none that isn't there.
	for _, name := range []string{"secret.html", ".local-athena-123", "incident-dir.html", "incident-out.html", "incident-in.html", "incident-none.html",
		"..%2F" + filepath.Base(filepath.Dir(outside)) + "%2Fincident-outside.html", "incident-..%2Fsecret.html", "%2Fetc%2Fpasswd"} {
		code, v := f.do(t, f.teamURL, "GET", "/api/reports/"+name, f.alice, "")
		if code != 404 || v["kind"] != "report" || strings.Contains(v["error"].(string), dir) {
			t.Errorf("%s: info: %d %v", name, code, v)
		}
		if code, _, got := post(f.teamURL, name, url.Values{"token": {f.alice}}); code != 404 || got == "no" {
			t.Errorf("%s: %d %q", name, code, got)
		}
	}

	// Who opened which is in the access log.
	log, err := team.ReadLog(f.teamDir, 200, "bob")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, e := range log {
		if e.Path == "/api/reports/"+html && e.Method == "POST" && e.Status == 200 {
			seen++
		}
	}
	if seen != 1 {
		t.Errorf("bob's report is in the log %d times: %+v", seen, log)
	}

	// The folder goes away while it runs: said, without where it was.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if code, v := f.do(t, f.teamURL, "GET", "/api/reports/"+html, f.alice, ""); code != 404 || strings.Contains(v["error"].(string), dir) {
		t.Errorf("no folder: %d %v", code, v)
	}
}

// With no folder set, there is nothing to open.
func TestKeptReportsOff(t *testing.T) {
	f := newTeamFixture(t)
	if code, v := f.do(t, f.teamURL, "GET", "/api/reports/incident-a.html", f.alice, ""); code != 404 || v["kind"] != "reports_off" {
		t.Errorf("off: %d %v", code, v)
	}
	if code, v := f.do(t, f.teamURL, "GET", "/api/reports/incident-a.html", "", ""); code != 403 {
		t.Errorf("off, without a link: %d %v", code, v)
	}
}

// TeamAddress is what links and messages say, in place of this computer's
// own address.
func TestTeamAddress(t *testing.T) {
	f := newTeamFixtureWith(t, func(f *teamFixture) {
		f.s.TeamAddress = "https://athena.example.com:8643/"
		f.s.AllowedHosts = []string{"athena.example.com"}
	})
	if got := f.s.TeamLink("abc"); got != "https://athena.example.com:8643/#token=abc" {
		t.Errorf("link: %s", got)
	}
	if code, v := f.do(t, f.owner, "GET", "/api/team", f.s.Token, ""); code != 200 || v["url"] != "https://athena.example.com:8643/" {
		t.Errorf("Team dialog: %d %v", code, v)
	}
}
