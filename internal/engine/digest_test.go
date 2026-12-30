package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDigest(t *testing.T) {
	dir := t.TempDir()
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	// The day summed up: 09:00 Berlin on the 9th to 09:00 on the 10th.
	from := time.Date(2026, 12, 9, 9, 0, 0, 0, berlin)
	to := from.AddDate(0, 0, 1)
	tgt := "10.0.0.1:80"
	var lines []string
	add := func(at time.Time, client, agent, path string, status int, lat float64) {
		lines = append(lines, changeLine(at.UTC(), client, agent, tgt, path, status, lat))
	}
	for i := 0; i < 100; i++ { // the day before: 100 requests, 2 of them 5xx
		st := 200
		if i < 2 {
			st = 502
		}
		add(from.Add(-24*time.Hour+time.Duration(i)*10*time.Minute), fmt.Sprintf("198.51.100.%d", i%20+1), browser, "/api/items", st, 0.1)
	}
	for i := 0; i < 120; i++ { // the day: 120, faster, with 5xx on orders
		add(from.Add(time.Duration(i)*10*time.Minute), fmt.Sprintf("198.51.100.%d", i%20+1), browser, "/api/items", 200, 0.05)
	}
	for i := 0; i < 4; i++ {
		add(from.Add(time.Hour+time.Duration(i)*time.Minute), "198.51.100.1", browser, fmt.Sprintf("/api/orders/%d", 1000+i), 500, 0.2)
	}
	add(from.Add(2*time.Hour), "198.51.100.2", browser, "/a`b\x1b[2Jc", 503, 0.2)
	for i, p := range []string{"/.env", "/.git/config", "/wp-login.php"} {
		add(from.Add(3*time.Hour+time.Duration(i)*time.Second), "203.0.113.50", "Mozilla/5.0 (compatible; Nuclei)", p, 404, 0.01)
	}
	add(to.Add(time.Hour), "198.51.100.3", browser, "/after", 500, 0.1) // after the day: left out
	writeGz(t, filepath.Join(dir, "2026/12/09/a.log.gz"), lines...)

	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	d, err := e.Digest(ctx, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Tables) != 1 {
		t.Fatalf("tables: %+v", d.Tables)
	}
	dt := d.Tables[0]
	if dt.Requests != 128 || dt.S5xx != 5 || dt.PrevRequests != 100 || dt.PrevS5xx != 2 || dt.Suspects != 1 || dt.Deploys != 2 {
		t.Errorf("figures: %+v", dt)
	}
	if len(dt.Errors) != 2 || dt.Errors[0].Path != "/api/orders/{n}" || dt.Errors[0].S5xx != 4 || dt.Errors[1].Path != "/a'b?[2Jc" {
		t.Errorf("5xx paths: %+v", dt.Errors)
	}
	got := strings.Join(d.Lines(), "\n")
	want := strings.Join([]string{
		"Daily digest, Wed 9 Dec 09:00 to Thu 10 Dec 09:00 CET",
		"alb_logs: 128 requests (+28% on the day before) · 5xx 3.9% (was 2.0%) · p95 50 ms (was 100 ms)",
		"  Most 5xx: `/api/orders/{n}` 4, `/a'b?[2Jc` 1",
		"  1 suspicious client, such as 203.0.113.50 (nuclei user agent, 3 probes)",
		// The target went quiet for hours before the day, and before the
		// request after it: as the dashboard's markers would show.
		"  2 target changes (deploys, scaling or failing health checks)",
		"No alerts.",
	}, "\n")
	if got != want {
		t.Errorf("lines:\n%s\nwant\n%s", got, want)
	}

	// The period's alerts, and how the objectives stand.
	r, err := ParseAlertRule("5xx>1%/24h")
	if err != nil {
		t.Fatal(err)
	}
	slo, err := ParseSLO("availability=99.9%")
	if err != nil {
		t.Fatal(err)
	}
	e.opts.Alerts, e.opts.SLOs = []AlertRule{r}, []SLO{slo}
	if cs := e.checkAlerts(ctx, from.Add(12*time.Hour)); len(cs) != 1 {
		t.Fatalf("alert changes: %+v", cs)
	}
	d, err = e.Digest(ctx, from, to)
	if err != nil {
		t.Fatal(err)
	}
	l := d.Lines()
	if got := strings.Join(l[len(l)-2:], "\n"); got != "1 alert: 5xx>1%/24h on alb_logs (still firing)\nObjective availability 99.9% on alb_logs: error budget spent" {
		t.Errorf("alerts and objectives:\n%s", got)
	}
	// Made on demand, it has watched for no alerts, and doesn't say there
	// were none; of one table, it has no other's figures or objectives.
	d.Unwatched()
	l = d.Lines()
	if b, _ := json.Marshal(d); strings.Contains(string(b), `"alerts"`) || strings.Contains(strings.Join(l, "\n"), "alert") {
		t.Errorf("made on demand: %s\n%s", b, strings.Join(l, "\n"))
	}
	if d, err := e.Digest(ctx, from, to, "waf_logs"); err != nil || len(d.Tables)+len(d.Boards)+len(d.SLOs) != 0 {
		t.Errorf("another table's: %+v %v", d, err)
	}
	if d, err := e.Digest(ctx, from, to, "alb_logs"); err != nil || len(d.Tables) != 1 || len(d.SLOs) != 1 {
		t.Errorf("one table's: %+v %v", d, err)
	}
	// The objective is as it stood then: of the logs up to that time.
	for at, want := range map[time.Time]int64{from.Add(-24*time.Hour + time.Minute): 1, from: 2, to: 7, to.AddDate(0, 0, 1): 8} {
		if d, err := e.Digest(ctx, at.Add(-24*time.Hour), at); err != nil || d.SLOs[0].Bad != want {
			t.Errorf("objective at %s: %+v %v, want %d bad", at, d.SLOs, err, want)
		}
	}
	if got := e.DigestTables(); !slices.Equal(got, []string{"alb_logs"}) {
		t.Errorf("tables: %v", got)
	}
	if at, err := e.NewestOf(ctx, e.DigestTables()); err != nil || !at.Equal(to.Add(time.Hour)) {
		t.Errorf("newest: %v %v", at, err)
	}
	if at, err := e.NewestOf(ctx, []string{"waf_logs"}); err != nil || !at.IsZero() {
		t.Errorf("newest of none: %v %v", at, err)
	}
	if unitOf(1, "Lambda crashes") != "Lambda crash" || unitOf(1, "queries") != "query" || unitOf(1, "flows") != "flow" {
		t.Error("one of a unit")
	}
	// An alert over before the period isn't in it.
	if d, err := e.Digest(ctx, from.AddDate(0, 0, -3), from.AddDate(0, 0, -2)); err != nil || len(d.Alerts) != 0 {
		t.Errorf("an earlier day: %+v %v", d.Alerts, err)
	}

	// A day with no logs says when the newest was.
	d, err = e.Digest(ctx, to.AddDate(0, 0, 2), to.AddDate(0, 0, 3))
	if err != nil {
		t.Fatal(err)
	}
	if l := d.Lines(); len(l) < 2 || l[1] != "alb_logs: no logs in this period (the newest is from Thu 10 Dec 10:00 CET)" {
		t.Errorf("an empty day: %q", l)
	}
	if _, err := e.Digest(ctx, to, from); err == nil {
		t.Error("a period backwards: no error")
	}
}

func TestPlainPathAndCommas(t *testing.T) {
	for in, want := range map[string]string{
		"/ok":                    "/ok",
		"":                       "(no path)",
		"/a`b":                   "/a'b",
		"/x\ny\u202e":            "/x?y?",
		strings.Repeat("é", 100): strings.Repeat("é", 80) + "…",
		"/<!channel> *bold* _i_": "/<!channel> *bold* _i_", // escaped where it is sent
	} {
		if got := plainPath(in); got != want {
			t.Errorf("plainPath(%q) = %q, want %q", in, got, want)
		}
	}
	for n, want := range map[int64]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567", -4500: "-4,500"} {
		if got := commas(n); got != want {
			t.Errorf("commas(%d) = %q, want %q", n, got, want)
		}
	}
}
