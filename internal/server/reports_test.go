package server

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/kept"
	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/team"
)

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
	f := newTeamFixtureWith(t, func(f *teamFixture) { f.s.Reports = kept.New(dir, nil) })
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
	log, _, err := team.ReadLog(f.teamDir, nil, 200, "bob")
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

// The list says what the reports' names do, newest first, and nothing of
// what else is in the folder.
func TestReportList(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	write := func(name string, hours int) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("12345"), 0o600); err != nil {
			t.Fatal(err)
		}
		when := at.Add(time.Duration(hours) * time.Hour)
		if err := os.Chtimes(p, when, when); err != nil {
			t.Fatal(err)
		}
	}
	const span = "-2026-12-19T08-20-2026-12-19T09-21"
	write("incident-alb_logs"+span+"-5xx-over-2.html", 1)
	write("incident-alb_logs"+span+"-p95-over-800ms.html", 5)
	write("incident-waf_logs"+span+"-alert-3-blocked.md", 3)
	write("incident-apigw_logs"+span+".html", 2)
	write("incident-by-hand.html", 4)
	write("incident-alb_logs-2026-13-19T08-20-2026-12-19T09-21.html", 0) // no such month
	write("secret.html", 9)
	write(".local-athena-123", 9)
	if err := os.Mkdir(filepath.Join(dir, "incident-dir.html"), 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink("secret.html", filepath.Join(dir, "incident-link.html")); err != nil {
			t.Fatal(err)
		}
	}
	f := newTeamFixtureWith(t, func(f *teamFixture) {
		f.s.Reports, f.s.ReportKeep = kept.New(dir, nil), 30*24*time.Hour
		f.s.ReportRule = func(slug string) string { return map[string]string{"5xx-over-2": "5xx>2%"}[slug] }
	})
	want := []string{
		"p95-over-800ms alb_logs", // a rule there is no longer
		" ",
		"alert 3: blocked waf_logs",
		" apigw_logs",
		"5xx>2% alb_logs",
		" ",
	}
	for who, c := range map[string]struct{ base, token string }{"owner": {f.owner, f.s.Token}, "bob, who only looks": {f.teamURL, f.bob}} {
		code, v := f.do(t, c.base, "GET", "/api/reports", c.token, "")
		if code != 200 || v["keep_seconds"] != float64(30*86400) || v["more"] != nil {
			t.Fatalf("%s: %d %v", who, code, v)
		}
		var got []string
		for _, x := range v["reports"].([]any) {
			r := x.(map[string]any)
			s := func(k string) string { v, _ := r[k].(string); return v }
			got = append(got, s("rule")+" "+s("table"))
			if !kept.IsName(s("name")) || r["size"] != float64(5) || s("at") == "" {
				t.Errorf("%s: %v", who, r)
			}
			if s("table") != "" && (s("from") != "2026-12-19T08:20:00Z" || s("to") != "2026-12-19T09:21:00Z") {
				t.Errorf("%s: %v", who, r)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", who, got, want)
		}
		if code, v := f.do(t, c.base, "GET", "/api/info", c.token, ""); code != 200 || v["reports"] != true {
			t.Errorf("%s: info: %d %v", who, code, v["reports"])
		}
	}
	if code, v := f.do(t, f.teamURL, "GET", "/api/reports", "nope", ""); code != 403 || v["reports"] != nil {
		t.Errorf("without a link: %d %v", code, v)
	}

	// The newest thousand, and how many there are past them.
	for i := range maxReports + 4 {
		write(fmt.Sprintf("incident-elb_logs%s-r%d.html", span, i), 10+i)
	}
	_, v := f.do(t, f.owner, "GET", "/api/reports", f.s.Token, "")
	l := v["reports"].([]any)
	if len(l) != maxReports || v["more"] != float64(10) || !strings.HasSuffix(l[0].(map[string]any)["name"].(string), fmt.Sprintf("-r%d.html", maxReports+3)) {
		t.Errorf("%d listed, more: %v, first: %v", len(l), v["more"], l[0])
	}

	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if code, v := f.do(t, f.owner, "GET", "/api/reports", f.s.Token, ""); code != 200 || len(v["reports"].([]any)) != 0 {
		t.Errorf("no folder: %d %v", code, v)
	}
}

// Whoever runs local-athena deletes a kept report; a teammate can't, and
// nothing but a report goes.
func TestDeleteReport(t *testing.T) {
	dir := t.TempDir()
	const name = "incident-alb_logs-2026-12-19T08-20-2026-12-19T09-21-5xx-over-2.html"
	for _, n := range []string{name, "incident-other.md", "notes.md", "incident-notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "incident-dir.html"), 0o700); err != nil {
		t.Fatal(err)
	}
	links := runtime.GOOS != "windows"
	if links {
		if err := os.Symlink("notes.md", filepath.Join(dir, "incident-link.html")); err != nil {
			t.Fatal(err)
		}
	}
	f := newTeamFixtureWith(t, func(f *teamFixture) { f.s.Reports = kept.New(dir, nil) })
	there := func(n string) bool { _, err := os.Lstat(filepath.Join(dir, n)); return err == nil }
	for who, token := range map[string]string{"alice": f.alice, "bob": f.bob, "nobody": "", "the owner's link, at the team's address": f.s.Token} {
		if code, v := f.do(t, f.teamURL, "DELETE", "/api/reports/"+name, token, ""); code != 403 || !there(name) {
			t.Errorf("%s: %d %v", who, code, v)
		}
	}
	del := func(n string) (int, map[string]any) {
		return f.do(t, f.owner, "DELETE", "/api/reports/"+url.PathEscape(n), f.s.Token, "")
	}
	for _, n := range []string{"notes.md", "incident-notes.txt", "incident-dir.html", "incident-link.html", "incident-none.html", "../" + filepath.Base(dir) + "/" + name} {
		was := there(n)
		if code, v := del(n); code != 404 || there(n) != was {
			t.Errorf("%s: %d %v", n, code, v)
		}
	}
	if !there(name) || !there("notes.md") || links && !there("incident-link.html") {
		t.Fatal("something is gone")
	}
	if code, v := del(name); code != 200 || v["deleted"] != true || there(name) {
		t.Errorf("deleting: %d %v", code, v)
	}
	if code, v := del(name); code != 404 || v["kind"] != "report" {
		t.Errorf("again: %d %v", code, v)
	}
	if _, v := f.do(t, f.owner, "GET", "/api/reports", f.s.Token, ""); len(v["reports"].([]any)) != 1 {
		t.Errorf("left: %v", v["reports"])
	}
}

// Encrypted ones open, are listed and are deleted as the plain ones are; what
// another key encrypted is only counted.
func TestSealedReports(t *testing.T) {
	dir := t.TempDir()
	store := func(k string) *kept.Store {
		t.Helper()
		key, err := sealed.NewKey(strings.Repeat(k, 32), "kept reports")
		if err != nil {
			t.Fatal(err)
		}
		return kept.New(dir, key)
	}
	const name, lost = "incident-alb_logs-2026-12-19T08-20-2026-12-19T09-21-5xx-over-2.html", "incident-waf_logs.html"
	st := store("a")
	if _, err := st.Save(name, "<p>Jane"); err != nil {
		t.Fatal(err)
	}
	if _, err := store("b").Save(lost, "x"); err != nil {
		t.Fatal(err)
	}
	f := newTeamFixtureWith(t, func(f *teamFixture) { f.s.Reports = st })
	list := func(token string) (int, map[string]any) {
		t.Helper()
		code, v := f.do(t, f.teamURL, "GET", "/api/reports", token, "")
		if code != 200 || v["sealed"] != true || v["locked"] != float64(1) {
			t.Fatalf("%d %v", code, v)
		}
		return len(v["reports"].([]any)), v
	}
	n, v := list(f.bob)
	if r := v["reports"].([]any)[0].(map[string]any); n != 1 || r["name"] != name || r["size"] != float64(7) || r["table"] != "alb_logs" {
		t.Errorf("%v", v)
	}
	res, err := f.client.PostForm(f.teamURL+"/api/reports/"+name, url.Values{"token": {f.bob}, "download": {"1"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(b) != "<p>Jane" || !strings.Contains(res.Header.Get("Content-Security-Policy"), "sandbox") || res.Header.Get("Content-Length") != "7" {
		t.Errorf("%q %v", b, res.Header)
	}
	if code, v := f.do(t, f.teamURL, "GET", "/api/reports/"+lost, f.bob, ""); code != 404 || v["kind"] != "report" {
		t.Errorf("another key's: %d %v", code, v)
	}
	// One that is damaged says so, and not what is wrong with the file.
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		p := filepath.Join(dir, e.Name())
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(p, fi.Size()-1); err != nil {
			t.Fatal(err)
		}
	}
	res, err = f.client.PostForm(f.teamURL+"/api/reports/"+name, url.Values{"token": {f.bob}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if msg := string(b); res.StatusCode != 404 || !strings.Contains(msg, "can't be read") || strings.Contains(msg, dir) || strings.Contains(msg, ".sealed") {
		t.Errorf("damaged: %d %q", res.StatusCode, b)
	}
	if code, v := f.do(t, f.owner, "DELETE", "/api/reports/"+name, f.s.Token, ""); code != 200 {
		t.Errorf("deleting: %d %v", code, v)
	}
	if n, _ := list(f.bob); n != 0 {
		t.Errorf("%d left", n)
	}
}

// With no folder set, there is nothing to open.
func TestKeptReportsOff(t *testing.T) {
	f := newTeamFixture(t)
	if code, v := f.do(t, f.owner, "GET", "/api/reports", f.s.Token, ""); code != 404 || v["kind"] != "reports_off" {
		t.Errorf("list, off: %d %v", code, v)
	}
	if _, v := f.do(t, f.owner, "GET", "/api/info", f.s.Token, ""); v["reports"] != false {
		t.Errorf("info, off: %v", v["reports"])
	}
	if code, v := f.do(t, f.owner, "DELETE", "/api/reports/incident-a.html", f.s.Token, ""); code != 404 || v["kind"] != "reports_off" {
		t.Errorf("deleting, off: %d %v", code, v)
	}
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
