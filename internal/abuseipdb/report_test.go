package abuseipdb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/abusemail"
)

var lastAt = time.Date(2026, 12, 21, 9, 5, 0, 123456000, time.UTC)

func kind(key, what string, n int64) abusemail.Kind {
	return abusemail.Kind{Key: key, What: what, Count: n, First: lastAt.Add(-5 * time.Minute), Last: lastAt}
}

func TestNewReport(t *testing.T) {
	ev := &abusemail.Evidence{Client: "118.25.6.39", First: lastAt.Add(-time.Hour), Last: lastAt, Kinds: []abusemail.Kind{
		kind("attacks", "attack attempts: SQL injection, path traversal", 1200), kind("logins", "failed logins", 1),
		kind("finding", "AWS GuardDuty reported it for guessing SSH passwords", 2)},
		// What isn't to be in it.
		Lines: []abusemail.Line{{Time: lastAt, What: "GET /patients/{masked}/.env"}}, Sites: []string{"shop.example.com"}, Requests: 9999}
	r := NewReport(ev)
	const want = "1,200 attack attempts: SQL injection, path traversal (2026-12-21 09:00:00 to 09:05:00). 1 failed login (2026-12-21 09:00:00 to 09:05:00). " +
		"Guessing SSH passwords (2026-12-21 09:00:00 to 09:05:00). Times are UTC."
	if r.Client != "118.25.6.39" || r.Comment != want || !r.At.Equal(lastAt.Truncate(time.Second)) || ids(r) != "16 18 21 22" {
		t.Errorf("%+v\n%s", r, ids(r))
	}
	for _, c := range []struct{ key, what, ids string }{
		{"attacks", "attack attempts: NoSQL injection", "21"}, {"probes", "requests for files", "21"}, {"signins", "failed sign-ins to our cloud account", "18"},
		{"tool", "requests made with the scanning tool Nikto", "19"}, {"fake", "requests by a program", "19"}, {"smuggling", "requests", "21"},
		{"flood", "requests in a flood", "4 19"}, {"blocked", "requests that our web application firewall blocked", "21"},
		{"refused", "connections that our firewall refused, to 25 ports", "14"}, {"finding", "AWS Security Hub reported it for scanning ports", "14"},
		{"finding", "AWS GuardDuty reported it for guessing Remote Desktop passwords", "18"},
	} {
		r := NewReport(&abusemail.Evidence{Client: "118.25.6.39", Last: lastAt, Kinds: []abusemail.Kind{kind(c.key, c.what, 3)}})
		if ids(r) != c.ids || strings.Contains(r.Comment, "AWS") || strings.Contains(r.Comment, "Hub") {
			t.Errorf("%s: %s, want %s: %s", c.what, ids(r), c.ids, r.Comment)
		}
	}
	// However much there is to say, it fits.
	ev.Kinds = nil
	for range 30 {
		ev.Kinds = append(ev.Kinds, kind("probes", "requests for files and pages that only somebody looking for a way in asks for", 40))
	}
	if r := NewReport(ev); utf8.RuneCountInString(r.Comment) > MaxComment || !strings.HasSuffix(r.Comment, "). Times are UTC.") {
		t.Errorf("%d characters: %s", len(r.Comment), r.Comment)
	}
}

func ids(r Report) string {
	var out []string
	for _, c := range r.Categories {
		out = append(out, fmt.Sprint(c.ID))
	}
	return strings.Join(out, " ")
}

func TestReport(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	var forms []url.Values
	f.answer = func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			io.WriteString(w, reported)
			return
		}
		b, _ := io.ReadAll(r.Body)
		v, err := url.ParseQuery(string(b))
		if err != nil {
			t.Error(err)
		}
		forms = append(forms, v)
		io.WriteString(w, `{"data":{"ipAddress":"118.25.6.39","abuseConfidenceScore":91}}`)
	}
	c := New(Options{Key: testKey, Dir: filepath.Join(t.TempDir(), "abuseipdb"), HTTP: f.Client(), Base: f.URL + "/api/v2"})
	addr := netip.MustParseAddr("118.25.6.39")
	if _, err := c.Check(ctx, addr); err != nil {
		t.Fatal(err)
	}
	r := Report{Client: "118.25.6.39", Categories: []Category{catGuess, catWeb}, Comment: "12 failed logins & more. Times are UTC.", At: lastAt}
	score, err := c.Report(ctx, r)
	if err != nil || score != 91 || len(forms) != 1 {
		t.Fatalf("%d %v", score, err)
	}
	q := f.asked[len(f.asked)-1]
	if q.Method != "POST" || q.URL.String() != "/api/v2/report" || q.Header.Get("Key") != testKey || q.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Errorf("asked %s %s %v", q.Method, q.URL, q.Header)
	}
	want := url.Values{"ip": {"118.25.6.39"}, "categories": {"18,21"}, "comment": {r.Comment}, "timestamp": {"2026-12-21T09:05:00+00:00"}}
	if fmt.Sprint(forms[0]) != fmt.Sprint(want) {
		t.Errorf("sent %v, want %v", forms[0], want)
	}
	// What was kept on it isn't used any more.
	if res, err := c.Check(ctx, addr); err != nil || res.Cached {
		t.Errorf("check after it: %+v %v", res, err)
	}

	n := len(f.asked)
	for _, ip := range []string{"10.0.0.1", "203.0.113.7", "::1", "fd00::1", "x", ""} {
		bad := r
		if bad.Client = ip; func() bool { _, err := c.Report(ctx, bad); return err == nil }() {
			t.Errorf("%q was reported", ip)
		}
	}
	for what, change := range map[string]func(*Report){
		"no category": func(r *Report) { r.Categories = nil }, "no comment": func(r *Report) { r.Comment = "" },
		"long": func(r *Report) { r.Comment = strings.Repeat("é", MaxComment+1) }, "no time": func(r *Report) { r.At = time.Time{} },
	} {
		bad := r
		if change(&bad); func() bool { _, err := c.Report(ctx, bad); return err == nil }() {
			t.Errorf("%s was reported", what)
		}
	}
	plain := New(Options{Key: testKey, Base: "http://api.example.com"})
	if _, err := plain.Report(ctx, r); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("plain HTTP: %v", err)
	}
	if len(f.asked) != n {
		t.Errorf("%d more were sent", len(f.asked)-n)
	}
}

func TestReportRefused(t *testing.T) {
	f := newFake(t)
	r := Report{Client: "118.25.6.39", Categories: []Category{catWeb}, Comment: "x", At: lastAt}
	var limit *LimitError
	for _, c := range []struct {
		name string
		code int
		body string
		ok   func(error) bool
	}{
		{"again", 429, `{"errors":[{"detail":"You can only report the same IP address (` + "`118.25.6.39`" + `) once in 15 minutes.","status":429,"source":{"parameter":"ip"}}]}`, func(err error) bool { return errors.Is(err, ErrAgain) }},
		{"used up", 429, `{"errors":[{"detail":"Daily rate limit of 1000 requests exceeded for this endpoint.","status":429}]}`, func(err error) bool { return errors.As(err, &limit) }},
		{"key", 401, `{"errors":[{"detail":"Authentication failed."}]}`, func(err error) bool { return errors.Is(err, ErrKey) }},
		{"bad", 422, `{"errors":[{"detail":"The timestamp must be\u001b[31m a date before\nnow.","status":422}]}`, func(err error) bool {
			return strings.HasPrefix(err.Error(), "AbuseIPDB didn't take it: The timestamp must be") && !strings.ContainsAny(err.Error(), "\x1b\n")
		}},
		{"bad, unsaid", 422, `<html>`, func(err error) bool { return strings.Contains(err.Error(), "422") }},
		{"redirect", 302, ``, func(err error) bool { return strings.Contains(err.Error(), "redirect") }},
		{"broken", 500, ``, func(err error) bool { return strings.Contains(err.Error(), "500") }},
		{"nonsense", 200, `<html>`, func(err error) bool { return strings.Contains(err.Error(), "look the address up") }},
	} {
		f.asked = nil
		f.answer = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://example.com/")
			w.WriteHeader(c.code)
			io.WriteString(w, c.body)
		}
		_, err := New(Options{Key: testKey, HTTP: f.Client(), Base: f.URL}).Report(context.Background(), r)
		if err == nil || !c.ok(err) || strings.Contains(err.Error(), testKey) || len(f.asked) != 1 {
			t.Errorf("%s: %v (%d requests)", c.name, err, len(f.asked))
		}
	}

	// So many a minute; checks have their own count.
	f.answer = func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"data":{"ipAddress":"118.25.6.39","abuseConfidenceScore":91}}`)
	}
	c := New(Options{Key: testKey, HTTP: f.Client(), Base: f.URL, Now: func() time.Time { return lastAt }})
	var errs []error
	for range MaxReports + 1 {
		_, err := c.Report(context.Background(), r)
		errs = append(errs, err)
	}
	if i := slices.IndexFunc(errs, func(err error) bool { return err != nil }); i != MaxReports || !errors.Is(errs[i], ErrBusyReports) {
		t.Errorf("%v", errs)
	}
	if _, err := c.Check(context.Background(), netip.MustParseAddr("118.25.6.39")); err != nil {
		t.Errorf("a check then: %v", err)
	}
}
