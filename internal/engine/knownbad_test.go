package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/ipranges"
)

// badListsFixture: the known-bad and Tor lists, in their publishers'
// formats, with addresses for the clients knownBadFixture's logs have.
func badListsFixture(t *testing.T, tor bool) *ipranges.Set {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"spamhaus-drop-v4.json": `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"45.14.32.0/22","sblid":"SBL611024","rir":"ripencc"}
{"type":"metadata","timestamp":1797638400,"records":2}
`,
		"feodo-tracker.txt": "# Feodo Tracker Botnet C2 IP Blocklist\n1.10.16.5\n",
	}
	if tor {
		files["tor-exits.txt"] = "185.220.101.1\n"
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := ipranges.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// knownBadFixture: ordinary clients, a botnet server on Spamhaus DROP too,
// another DROP address, and a Tor exit, all asking for ordinary pages.
func knownBadFixture(t *testing.T, set *ipranges.Set, allow string) *Engine {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	const browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
	var lines []string
	n := 0
	add := func(client string, status, times int) {
		for i := 0; i < times; i++ {
			n++
			lines = append(lines, changeLine(at.Add(time.Duration(n)*time.Second), client, browser, "10.0.0.1:80", "/products/7", status, 0.01))
		}
	}
	for c := 1; c <= 4; c++ {
		add(fmt.Sprintf("198.51.100.%d", c), 200, 5)
	}
	add("1.10.16.5", 200, 3)
	add("45.14.33.9", 404, 2)
	add("185.220.101.1", 200, 5)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"), lines...)
	o := Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb"), IPRanges: set}
	if allow != "" {
		p := filepath.Join(t.TempDir(), "allowlist.txt")
		if err := os.WriteFile(p, []byte(allow), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := allowlist.Open(p, allowlist.Options{})
		if err != nil {
			t.Fatal(err)
		}
		o.Allowlist = f
	}
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestKnownBadLists(t *testing.T) {
	ctx := context.Background()
	e := knownBadFixture(t, badListsFixture(t, true), "")
	hour := DashboardRequest{Table: "alb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
	d, err := e.Dashboard(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	// Known-bad addresses are suspicious for that alone; a Tor exit isn't.
	sus := d.Panels["suspects"].Result
	if got, want := rowsText(t, sus, "client_ip", "why", "listed"), "1.10.16.5 | on a known-bad list: Spamhaus DROP SBL256894; Feodo Tracker | Spamhaus DROP SBL256894; Feodo Tracker\n"+
		"45.14.33.9 | on a known-bad list: Spamhaus DROP SBL611024 | Spamhaus DROP SBL611024"; got != want {
		t.Errorf("suspects:\n%s\nwant\n%s", got, want)
	}
	// The listed panel: one row a kind, each client counted once.
	if got, want := rowsText(t, d.Panels["listed"].Result, "listed", "lists", "requests", "clients", "4xx"),
		"known-bad | Feodo Tracker, Spamhaus DROP | 5 | 2 | 2\ntor | Tor exits | 5 | 1 | 0"; got != want {
		t.Errorf("listed:\n%s\nwant\n%s", got, want)
	}
	// Top clients say which are Tor exits.
	clients := d.Panels["clients"].Result
	for i := range clients.Rows {
		ip, listed := col(t, clients, i, "client_ip"), col(t, clients, i, "listed")
		want := map[string]string{
			"185.220.101.1": "Tor exit",
			"1.10.16.5":     "Spamhaus DROP SBL256894; Feodo Tracker",
			"45.14.33.9":    "Spamhaus DROP SBL611024",
		}[ip]
		if want == "" {
			want = "<nil>"
		}
		if listed != want {
			t.Errorf("clients: %s listed %q, want %q", ip, listed, want)
		}
	}

	// The filter.
	for v, want := range map[string]string{"tor": "5", "known-bad": "5", "none": "20", "Known-Bad": "5"} {
		req := hour
		req.Filter.Listed = v
		fd, err := e.Dashboard(ctx, req)
		if err != nil {
			t.Fatalf("listed=%s: %v", v, err)
		}
		if got := col(t, fd.Panels["totals"].Result, 0, "requests"); got != want {
			t.Errorf("listed=%s: %s requests, want %s", v, got, want)
		}
	}
	req := hour
	req.Filter.Listed = "tor'; DROP TABLE alb_logs; --"
	if _, err := e.Dashboard(ctx, req); err == nil || !strings.Contains(err.Error(), "use tor, known-bad or none") {
		t.Errorf("bad listed value: %v", err)
	}

	// The suspects alert tells of them.
	tbl := e.tablesNow()[0]
	list, err := e.suspectsIn(ctx, tbl, time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC), time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC), true)
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	for _, s := range list {
		said = append(said, s.String())
	}
	if got, want := strings.Join(said, "\n"), "1.10.16.5 (on Spamhaus DROP SBL256894; Feodo Tracker)\n45.14.33.9 (on Spamhaus DROP SBL611024)"; got != want {
		t.Errorf("alert:\n%s\nwant\n%s", got, want)
	}

	// SQL.
	r, err := e.Query(ctx, "SELECT ip_known_bad('1.10.16.5:443') AS a, ip_known_bad('198.51.100.1') AS b, is_tor('185.220.101.1') AS c, is_tor('1.10.16.5') AS d", 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := rowsText(t, r, "a", "b", "c", "d"); got != "Spamhaus DROP SBL256894; Feodo Tracker | <nil> | true | false" {
		t.Errorf("functions: %s", got)
	}
	var names []string
	for _, f := range e.Info().IPRanges.Functions {
		names = append(names, f.Name)
	}
	if got := strings.Join(names, ","); got != "ip_crawler,ip_cloud,fake_bot,ip_known_bad,is_tor" {
		t.Errorf("info functions: %s", got)
	}

	// The trace says so too.
	tr, err := e.Trace(ctx, TraceRequest{Table: "alb_logs", Time: "2026-12-10 10:00:21", Client: "1.10.16.5"})
	if err != nil {
		t.Fatal(err)
	}
	if tr.ClientBad != "Spamhaus DROP SBL256894; Feodo Tracker" || tr.ClientTor {
		t.Errorf("trace: %q %v", tr.ClientBad, tr.ClientTor)
	}

	// The allowlist still has the last word.
	allowed := knownBadFixture(t, badListsFixture(t, true), "45.14.33.9\n")
	d, err = allowed.Dashboard(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(colValues(d.Panels["suspects"].Result, "client_ip"), " "); got != "1.10.16.5" {
		t.Errorf("with the allowlist: %s", got)
	}
}

func TestKnownBadWithoutLists(t *testing.T) {
	ctx := context.Background()
	// The known-bad lists but not Tor's: is_tor and the tor filter say how
	// to get it, and the panel has the known-bad row alone.
	e := knownBadFixture(t, badListsFixture(t, false), "")
	if _, err := e.Query(ctx, "SELECT is_tor('185.220.101.1')", 10, ""); err == nil || !strings.Contains(err.Error(), "ipranges download tor") {
		t.Errorf("is_tor without its list: %v", err)
	}
	hour := DashboardRequest{Table: "alb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
	d, err := e.Dashboard(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := rowsText(t, d.Panels["listed"].Result, "listed"); got != "known-bad" {
		t.Errorf("listed: %s", got)
	}
	req := hour
	req.Filter.Listed = "tor"
	if _, err := e.Dashboard(ctx, req); err == nil || !strings.Contains(err.Error(), "ipranges download tor") {
		t.Errorf("tor filter without its list: %v", err)
	}

	// No lists at all: no panel, no column, nothing flagged for them.
	plain := knownBadFixture(t, nil, "")
	if _, err := plain.Query(ctx, "SELECT ip_known_bad('1.10.16.5')", 10, ""); err == nil || !strings.Contains(err.Error(), "ipranges download known-bad") {
		t.Errorf("ip_known_bad without lists: %v", err)
	}
	d, err = plain.Dashboard(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Panels["listed"]; ok {
		t.Error("listed panel without the lists")
	}
	if d.Panels["suspects"].Result != nil && len(d.Panels["suspects"].Result.Rows) != 0 {
		t.Errorf("suspects without the lists: %s", rowsText(t, d.Panels["suspects"].Result, "client_ip"))
	}
	req.Filter.Listed = "none"
	if _, err := plain.Dashboard(ctx, req); err == nil || !strings.Contains(err.Error(), "known-bad tor") {
		t.Errorf("none filter without lists: %v", err)
	}
}

// AbuseIPDB's list is one of the known-bad lists: a client on it is a
// suspicious client, which the row, the alert and the panel name it for.
func TestKnownBadAbuseIPDB(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "abuseipdb.json"), []byte(`{"meta":{"generatedAt":"2026-12-10T09:00:00+00:00"},"data":[
{"ipAddress":"1.10.16.5","abuseConfidenceScore":100},{"ipAddress":"45.14.33.9","abuseConfidenceScore":87},{"ipAddress":"9.9.9.9","abuseConfidenceScore":100}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := ipranges.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := knownBadFixture(t, set, "")
	hour := DashboardRequest{Table: "alb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
	d, err := e.Dashboard(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := rowsText(t, d.Panels["suspects"].Result, "client_ip", "why", "listed"), "1.10.16.5 | on a known-bad list: AbuseIPDB score 100 | AbuseIPDB score 100\n"+
		"45.14.33.9 | on a known-bad list: AbuseIPDB score 87 | AbuseIPDB score 87"; got != want {
		t.Errorf("suspects:\n%s\nwant\n%s", got, want)
	}
	if got, want := rowsText(t, d.Panels["listed"].Result, "listed", "lists", "requests", "clients"), "known-bad | AbuseIPDB | 5 | 2"; got != want {
		t.Errorf("listed: %s, want %s", got, want)
	}
	list, err := e.suspectsIn(ctx, e.tablesNow()[0], time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC), time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].String() != "1.10.16.5 (on AbuseIPDB score 100)" {
		t.Errorf("alert: %v", list)
	}
}
