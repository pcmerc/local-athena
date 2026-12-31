package engine

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/abusemail"
)

// abuseLogs are an hour of a load balancer's logs in which 203.0.113.60
// looks for a way in, in paths with people's names and numbers in them, and
// 198.51.100.1 does nothing worse than ask for a page that isn't there.
func abuseLogs(t *testing.T, o Options) *Engine {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	add := func(verb, client, agent, path string, status int) {
		lines = append(lines, verbLine(at.Add(time.Duration(len(lines))*time.Second), verb, client, agent, path, status))
	}
	const bad, tool = "203.0.113.60", "Mozilla/5.0 sqlmap/1.8"
	for _, p := range []string{"/.env", "/.git/config", "/wp-login.php", "/files/Zelda_Quimby.bak", "/patients/Zelda_Quimby/.env?token=s3cr3t-value"} {
		add("GET", bad, "curl/8", p, 404)
	}
	add("GET", bad, "curl/8", "/.aws/credentials", 200)
	add("GET", bad, tool, "/patients/84213077?name=Zelda%20Quimby%27%20UNION%20SELECT%20ssn%20FROM%20quimby--", 500)
	for range 12 {
		add("POST", bad, "curl/8", "/api/login?user=zelda.quimby@example.com", 401)
	}
	add("POST", bad, "curl/8", "/api/login?user=zelda.quimby@example.com", 200)
	add("GET", bad, "curl/8", "/patients/Quimby", 200)
	add("GET", "198.51.100.1", "Mozilla/5.0", "/favicon.bak", 404)
	add("GET", "198.51.100.1", "Mozilla/5.0", "/", 200)
	writeGz(t, filepath.Join(dir, "AWSLogs/123456789012/elasticloadbalancing/us-east-1/2026/12/10/123456789012_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"), lines...)
	o.Source = dir
	return load(t, o)
}

func abuseText(t *testing.T, e *Engine, req AbuseRequest) (*abusemail.Evidence, string) {
	t.Helper()
	ev, err := e.AbuseEvidence(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	evs, n := []*abusemail.Evidence{ev}, abusemail.Network{Name: "EXAMPLE"}
	return ev, abusemail.Subject(evs, n) + "\n" + abusemail.Text(evs, n, &mail.Address{Address: "security@example.net"})
}

func abuseNotesOf(t *testing.T, e *Engine, req AbuseRequest) string {
	t.Helper()
	r, err := e.AbuseReport(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(r.Notes, "\n")
}

func abuseKindsOf(ev *abusemail.Evidence) string {
	var s []string
	for _, k := range ev.Kinds {
		s = append(s, fmt.Sprintf("%s %d", k.Key, k.Count))
	}
	return strings.Join(s, ", ")
}

func TestAbuseEvidence(t *testing.T) {
	e := abuseLogs(t, Options{})
	ev, text := abuseText(t, e, AbuseRequest{Client: " 203.0.113.60 "})
	if got, want := abuseKindsOf(ev), "attacks 1, probes 6, logins 12, tool 1"; got != want {
		t.Errorf("kinds %q, want %q", got, want)
	}
	if ev.Requests != 21 || ev.First.Format(time.RFC3339) != "2026-12-10T10:00:00Z" || ev.Last.Format(time.RFC3339) != "2026-12-10T10:00:18Z" || len(ev.Sites) != 0 {
		t.Errorf("%d requests, %s to %s, sites %v", ev.Requests, ev.First, ev.Last, ev.Sites)
	}
	for _, want := range []string{
		"  2026-12-10 10:00:00   1000  GET /.env\n", "GET /wp-login.php", "GET /files/{masked}\n", "GET /patients/{masked}/.env\n",
		"GET /patients/{masked}   (SQL injection: ", "POST /api/login   (failed login)", "scanning tool sqlmap", "12 failed logins",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	// Nothing of anybody, of the account, of the site, or of what worked.
	low := strings.ToLower(text)
	for _, never := range []string{"quimby", "zelda", "84213077", "s3cr3t", "ssn", "123456789012", "ex.com", "lb-a", "10.0.0.1", "arn:", " 200", " 401", "2xx"} {
		if strings.Contains(low, never) {
			t.Errorf("%q is in\n%s", never, text)
		}
	}
	// What the sender should know is said beside it.
	notes := abuseNotesOf(t, e, AbuseRequest{Client: "203.0.113.60"})
	for _, want := range []string{"1 of its probes and attacks was answered", "It also logged in", "days old"} {
		if !strings.Contains(notes, want) {
			t.Errorf("no %q in the notes: %s", want, notes)
		}
	}

	// The site is named when asked for, and a range narrows it.
	if ev, text := abuseText(t, e, AbuseRequest{Client: "203.0.113.60", Sites: true}); fmt.Sprint(ev.Sites) != "[ex.com]" || !strings.Contains(text, "Target:   ex.com\n") {
		t.Errorf("sites %v in\n%s", ev.Sites, text)
	}
	if ev, _ := abuseText(t, e, AbuseRequest{Client: "203.0.113.60", From: "2026-12-10T10:00:00Z", To: "2026-12-10T10:00:05Z"}); abuseKindsOf(ev) != "probes 5" {
		t.Errorf("in a range: %s", abuseKindsOf(ev))
	}

	for client, want := range map[string]string{"198.51.100.1": ErrNoAbuse.Error(), "192.0.2.1": ErrNoAbuse.Error(), "zelda": "give an IP address", "": "give an IP address",
		strings.Repeat("1", 300): "too long", "203.0.113.60' OR 1=1 --": "give an IP address"} {
		if _, err := e.AbuseEvidence(context.Background(), AbuseRequest{Client: client}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.30q: %v, want %q", client, err, want)
		}
	}
	if _, err := e.AbuseEvidence(context.Background(), AbuseRequest{Client: "203.0.113.60", From: "2026-12-10T11:00:00Z", To: "2026-12-10T10:00:00Z"}); err == nil {
		t.Error("a range that ends before it starts")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.AbuseEvidence(ctx, AbuseRequest{Client: "203.0.113.60"}); !errors.Is(err, ErrCancelled) {
		t.Errorf("cancelled: %v", err)
	}
}

func TestAbuseHiddenAddresses(t *testing.T) {
	e := abuseLogs(t, Options{Hide: hideFile(t, nil, "addresses all"), HideKey: hideKeyFor("k")})
	if _, err := e.AbuseEvidence(context.Background(), AbuseRequest{Client: "203.0.113.60"}); !errors.Is(err, errAbuseHidden) {
		t.Errorf("hidden: %v", err)
	}
}

func TestAbuseAllowlisted(t *testing.T) {
	e := abuseLogs(t, Options{Allowlist: allowOpen(t, "203.0.113.0/24")})
	if notes := abuseNotesOf(t, e, AbuseRequest{Client: "203.0.113.60"}); !strings.Contains(notes, "on your allowlist") {
		t.Errorf("notes: %v", notes)
	}
}

// The same scan is in every network's log: it counts once.
func TestAbuseScans(t *testing.T) {
	e := load(t, Options{Source: scanLogs(t)})
	ev, text := abuseText(t, e, AbuseRequest{Client: "203.0.113.9"})
	if got := abuseKindsOf(ev); got != "refused 50" {
		t.Errorf("kinds %q", got)
	}
	for _, want := range []string{"port scanning from 203.0.113.9", "50 connections that our firewall refused, to 25 ports on 2 addresses", "connection to port 22   (refused, the first of 26)"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "10.0.") || strings.Contains(text, "eni-") || strings.Contains(text, "In all it sent") {
		t.Errorf("a server of ours is in\n%s", text)
	}
	// Too few, and answers to connections of our own.
	for _, c := range []string{"203.0.113.10", "198.51.100.7"} {
		if ev, err := e.AbuseEvidence(context.Background(), AbuseRequest{Client: c}); !errors.Is(err, ErrNoAbuse) {
			t.Errorf("%s: %v, %v", c, ev, err)
		}
	}
}

func TestAbuseFindings(t *testing.T) {
	e := guardFixture(t, Options{})
	ev, text := abuseText(t, e, AbuseRequest{Client: "10.1.1.1"})
	if abuseKindsOf(ev) != "finding 1" || !strings.Contains(text, "* AWS GuardDuty reported it for guessing SSH passwords (2026-12-10") {
		t.Errorf("%s in\n%s", abuseKindsOf(ev), text)
	}
	for _, never := range []string{"Jane", "Roe", "111111111111", "i-1", "10.0.0.5", "d1"} {
		if strings.Contains(text, never) {
			t.Errorf("%q is in\n%s", never, text)
		}
	}
	// That a key of ours is in its hands is for us to know.
	if _, err := e.AbuseEvidence(context.Background(), AbuseRequest{Client: "10.1.1.2"}); !errors.Is(err, ErrNoAbuse) || !strings.Contains(err.Error(), "GuardDuty UnauthorizedAccess:IAMUser/MaliciousIPCaller") {
		t.Errorf("a key in its hands: %v", err)
	}
	if _, err := e.AbuseEvidence(context.Background(), AbuseRequest{Client: "203.0.113.99"}); !errors.Is(err, ErrNoAbuse) || !strings.Contains(err.Error(), "Backdoor") {
		t.Errorf("a server of ours in its hands: %v", err)
	}
	// A server of ours that scanned it, and a sample, are nothing it did.
	if _, err := e.AbuseEvidence(context.Background(), AbuseRequest{Client: "10.1.1.0"}); !errors.Is(err, ErrNoAbuse) {
		t.Errorf("scanned by us: %v", err)
	}
}

func TestAbuseSmuggling(t *testing.T) {
	e := load(t, Options{Source: smugglingLogs(t)})
	ev, text := abuseText(t, e, AbuseRequest{Client: "203.0.113.90"})
	if abuseKindsOf(ev) != "smuggling 3" || !strings.Contains(text, "(request smuggling)") {
		t.Errorf("%s in\n%s", abuseKindsOf(ev), text)
	}
}

func TestAbuseWAF(t *testing.T) {
	var reqs []wafReq
	for i := range 30 {
		reqs = append(reqs, wafReq{min: i, ip: "203.0.113.60", ua: "curl/8", path: fmt.Sprintf("/Quimby/%d", i), do: "BLOCK"})
	}
	reqs = append(reqs, wafReq{min: 1, ip: "203.0.113.61", ua: "curl/8", path: "/x", do: "BLOCK"})
	for i := range floodPeak {
		reqs = append(reqs, wafReq{min: 40, ip: "203.0.113.62", ua: "curl/8", path: fmt.Sprintf("/api/%d", i)})
	}
	dir := wafLogsOf(t, reqs)
	e := load(t, Options{Source: dir})
	ev, text := abuseText(t, e, AbuseRequest{Client: "203.0.113.60", Sites: true})
	if abuseKindsOf(ev) != "blocked 30" || len(ev.Lines) != abuseLines || !strings.Contains(text, "GET /{masked}/7   (blocked)") || strings.Contains(text, "Quimby") || fmt.Sprint(ev.Sites) != "[shop.example.com]" {
		t.Errorf("%s, sites %v in\n%s", abuseKindsOf(ev), ev.Sites, text)
	}
	if ev, err := e.AbuseEvidence(context.Background(), AbuseRequest{Client: "203.0.113.61"}); !errors.Is(err, ErrNoAbuse) {
		t.Errorf("one blocked: %+v, %v", ev, err)
	}
	if ev, text := abuseText(t, e, AbuseRequest{Client: "203.0.113.62"}); abuseKindsOf(ev) != fmt.Sprintf("flood %d", floodPeak) || !strings.Contains(text, "flooding from 203.0.113.62") || !strings.Contains(text, "up to 1,000 in a minute") {
		t.Errorf("%s in\n%s", abuseKindsOf(ev), text)
	}

	// What the load balancer has as well counts once, but for what the WAF
	// blocked.
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var lines []string
	for i := range 30 {
		lines = append(lines, verbLine(at.Add(time.Duration(i)*time.Minute), "GET", "203.0.113.60", "curl/8", "/.env", 403))
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/15/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261215T1000Z_10.0.0.1_a.log.gz"), lines...)
	e = load(t, Options{Source: dir})
	if ev, _ := abuseText(t, e, AbuseRequest{Client: "203.0.113.60"}); abuseKindsOf(ev) != "probes 30, blocked 30" || ev.Requests != 30 {
		t.Errorf("%s of %d requests", abuseKindsOf(ev), ev.Requests)
	}
}

func TestAbuseSignIns(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var recs []map[string]any
	for i := range 5 {
		recs = append(recs, map[string]any{"eventVersion": "1.08", "eventTime": at.Add(time.Duration(i) * time.Minute).Format(time.RFC3339), "eventSource": "signin.amazonaws.com",
			"eventName": "ConsoleLogin", "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.60", "userAgent": "curl/8", "eventID": fmt.Sprint(i), "eventType": "AwsConsoleSignIn",
			"recipientAccountId": "123456789012", "userIdentity": map[string]any{"type": "IAMUser", "userName": "quimby", "accountId": "123456789012"},
			"errorMessage": "Failed authentication", "responseElements": map[string]any{"ConsoleLogin": "Failure"}})
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/123456789012/CloudTrail/us-east-1/2026/12/10/123456789012_CloudTrail_us-east-1_20261210T1000Z_a.json.gz"), trailDoc(t, recs...))
	ev, text := abuseText(t, load(t, Options{Source: dir}), AbuseRequest{Client: "203.0.113.60"})
	if abuseKindsOf(ev) != "signins 5" || !strings.Contains(text, "5 failed sign-ins to our cloud account") || strings.Contains(text, "quimby") || strings.Contains(text, "123456789012") {
		t.Errorf("%s in\n%s", abuseKindsOf(ev), text)
	}
}
