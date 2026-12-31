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
)

// allowFixture is the suspects fixture with an allowlist that covers, in
// turn: a client outright, one by its user agent, one by the path it
// asked for, and one request of a fourth. The last line matches nothing,
// and holds a quote and a placeholder.
func allowFixture(t *testing.T) (*Engine, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	src := "# known good\n" +
		"203.0.113.51\n" +
		"ua:\"Python-Requests/\" 203.0.113.53\n" +
		"path:/api/login\n" +
		"path:/.env 203.0.113.50\n" +
		"ua:\"it's {where} and {t}\" 192.0.2.0/24\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := allowlist.Open(path, allowlist.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return suspectsFixture(t, true, func(o *Options) { o.Allowlist = f }), path
}

func TestAllowlist(t *testing.T) {
	ctx := context.Background()
	hour := DashboardRequest{Table: "alb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
	e, path := allowFixture(t)

	clients := func(r *Result, extra string) string {
		var got []string
		for i := range r.Rows {
			s := col(t, r, i, "client_ip") + " | " + col(t, r, i, "why")
			if extra != "" {
				s += " | " + col(t, r, i, extra)
			}
			got = append(got, s)
		}
		return strings.Join(got, "\n")
	}
	d, err := e.Dashboard(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	// The prober on line 2 is gone, and so are the burst (its every request
	// came with the user agent of line 3) and the 401s (the path of line
	// 4); the scanner's /.env (line 5) no longer counts, its other probes do.
	want := "203.0.113.50 | nuclei user agent · 4 probes, such as /.git/config, /cgi-bin/luci, /phpmyadmin/index.php\n" +
		"198.51.100.97 | 1 attack attempt (SQL injection), 1 answered 2xx\n" +
		"203.0.113.54 | 5 blocked by the WAF"
	if got := clients(d.Panels["suspects"].Result, ""); got != want {
		t.Errorf("suspects:\n%s\nwant\n%s", got, want)
	}
	if st := d.Allowlist; st == nil || st.Entries != 5 || st.Error != "" || st.Show {
		t.Errorf("state: %+v", st)
	}
	a := d.Panels["allowlisted"].Result
	if col(t, a, 0, "requests") != "235" || col(t, a, 0, "clients") != "4" {
		t.Errorf("allowlisted: %v", a.Rows)
	}

	// Shown: everyone, with what the allowlist covers of each.
	show := hour
	show.ShowKnown = true
	if d, err = e.Dashboard(ctx, show); err != nil {
		t.Fatal(err)
	}
	want = "203.0.113.50 | nuclei user agent · 5 probes, such as /.env, /.git/config, /cgi-bin/luci | 1\n" +
		"198.51.100.97 | 1 attack attempt (SQL injection), 1 answered 2xx | 0\n" +
		"203.0.113.51 | 4 probes, such as /.aws/credentials, /.env, /wp-admin/setup-config.php | 4\n" +
		"203.0.113.53 | 200 requests in a minute | 200\n" +
		"203.0.113.52 | 100% answered 4xx | 30\n" +
		"203.0.113.54 | 5 blocked by the WAF | 0"
	if got := clients(d.Panels["suspects"].Result, "allowlisted"); got != want {
		t.Errorf("shown:\n%s\nwant\n%s", got, want)
	}
	if !d.Allowlist.Show {
		t.Error("state doesn't say shown")
	}

	// The blocklist never shows them, and leaves off an address an entry
	// names even for some of its requests.
	b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: show})
	if err != nil {
		t.Fatal(err)
	}
	if b.Suspects != 3 || strings.Join(b.IPv4, ",") != "198.51.100.97/32,203.0.113.54/32" || len(b.Skipped) != 1 ||
		b.Skipped[0].Client != "203.0.113.50" || b.Skipped[0].Why != "on the allowlist (line 5)" {
		t.Errorf("blocklist: %+v", b)
	}
	if !strings.Contains(b.Files[0].Text, "\n,left out: on the allowlist (line 5),203.0.113.50,") {
		t.Errorf("evidence: %s", b.Files[0].Text)
	}

	// The alert and the digest: the same.
	tbl := e.tablesNow()[0]
	from, to := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC), time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
	list, err := e.suspectsIn(ctx, tbl, from, to, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].client != "203.0.113.50" || list[0].probes != 4 ||
		list[1].String() != "198.51.100.97 (1 attack attempt (SQL injection) with 1 answered 2xx)" {
		t.Errorf("scanners: %+v", list)
	}

	// A line gone wrong: nobody is left out, the dashboard says why, and
	// the blocklist won't be made.
	if err := os.WriteFile(path, []byte("203.0.113.51\nnope\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.opts.Allowlist.Reload(); err == nil {
		t.Fatal("a broken allowlist read")
	}
	if d, err = e.Dashboard(ctx, hour); err != nil {
		t.Fatal(err)
	}
	if st := d.Allowlist; st == nil || !strings.Contains(st.Error, "line 2:") {
		t.Errorf("state: %+v", st)
	}
	if len(d.Panels["suspects"].Result.Rows) != 6 || d.Panels["allowlisted"] != nil {
		t.Errorf("with a broken allowlist: %v", d.Panels["suspects"].Result.Rows)
	}
	if _, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: hour}); err == nil || !strings.Contains(err.Error(), "fix it first") {
		t.Errorf("blocklist with a broken allowlist: %v", err)
	}

	// Fixed: used again, on the next look.
	if err := os.WriteFile(path, []byte("203.0.113.51\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.opts.Allowlist.Reload(); err != nil {
		t.Fatal(err)
	}
	if d, err = e.Dashboard(ctx, hour); err != nil {
		t.Fatal(err)
	}
	if r := d.Panels["suspects"].Result; len(r.Rows) != 5 || col(t, d.Panels["allowlisted"].Result, 0, "requests") != "4" {
		t.Errorf("fixed: %v", r.Rows)
	}

	// A query made from a version long gone says to run it again.
	if _, err := e.Query(ctx, "SELECT allow_client('203.0.113.51', 999)", 10, ""); err == nil || !strings.Contains(err.Error(), "run it again") {
		t.Errorf("old version: %v", err)
	}
	cur, _ := e.opts.Allowlist.Current()
	if got := one(t, e, fmt.Sprintf("SELECT allow_client('203.0.113.51:443', %d)", cur.Version))[0]; got != "*1" {
		t.Errorf("allow_client: %v", got)
	}
}

// Without an allowlist the query is as it was: nothing joined.
func TestAllowlistOff(t *testing.T) {
	o := suspectOpts{limit: 15}
	// The allowlist's names: known (its CTE), known_ip, known_k, known_row
	// and allowlisted. (known_bad is the known-bad lists', not its.)
	q := suspectsSQL(o)
	for _, w := range []string{"known AS", "JOIN known", "known_ip", "known_k", "known_row", "allowlisted", allowFunc} {
		if strings.Contains(q, w) {
			t.Errorf("query without an allowlist mentions it (%s):\n%s", w, q)
		}
	}
	l, err := allowlist.Parse([]byte("path:/health\n"), allowlist.Options{})
	if err != nil {
		t.Fatal(err)
	}
	o.allow = l
	q = suspectsSQL(o)
	if strings.Contains(q, allowFunc) || !strings.Contains(q, "CAST({raw_path} AS VARCHAR) = "+sqlText("/health")) {
		t.Errorf("a path alone needs no lookups:\n%s", q)
	}
}

func TestAllowlistReview(t *testing.T) {
	ctx := context.Background()
	e, path := allowFixture(t)
	b, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(b, "198.51.100.1 until:2020-01-01\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.opts.Allowlist.Reload(); err != nil {
		t.Fatal(err)
	}
	hour := DashboardRequest{Table: "alb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z",
		Filter: DashboardFilter{Status: "4xx"}}
	rv, err := e.ReviewAllowlist(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(rv.Entries) != 6 || rv.Table != "alb_logs" || rv.Days < 0 {
		t.Fatalf("review: %+v", rv)
	}
	var total int64
	for _, r := range rv.Entries {
		total += r.Requests
		switch r.Line {
		case 2, 3, 4:
			if r.Requests == 0 || r.Clients == 0 || r.LastSeen == nil || r.Stale {
				t.Errorf("line %d: %+v", r.Line, r)
			}
		case 5:
			if r.Requests != 1 || r.Clients != 1 || r.Stale {
				t.Errorf("line 5: %+v", r)
			}
		case 6:
			if r.Requests != 0 || r.LastSeen != nil || !r.Stale {
				t.Errorf("line 6 should be stale: %+v", r)
			}
		case 7:
			if !r.Expired || r.Stale || r.Until != "2020-01-01" || r.Text != "198.51.100.1 until:2020-01-01" {
				t.Errorf("line 7: %+v", r)
			}
		default:
			t.Errorf("line %d: %+v", r.Line, r)
		}
	}
	// The filter is left out: the same 235 requests the panel says it left out.
	if total != 235 {
		t.Errorf("%d requests in all", total)
	}
	d, err := e.Dashboard(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	if d.Allowlist == nil || d.Allowlist.Expired != 1 || d.Allowlist.Entries != 5 {
		t.Errorf("state: %+v", d.Allowlist)
	}
	if _, err := e.ReviewAllowlist(ctx, DashboardRequest{Table: "nope"}); err == nil {
		t.Error("an unknown table reviewed")
	}
}
