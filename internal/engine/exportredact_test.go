package engine

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sample"
)

func TestExportRedacted(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 400, Seed: 5, Format: "all"}); err != nil {
		t.Fatal(err)
	}
	rd := redact.New(bytes.Repeat([]byte{9}, 32))
	e := open(t, Options{Source: dir, Redactor: rd})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out")
	got, err := e.ExportParquet(ctx, ExportOptions{Dir: out, Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) < 10 {
		t.Fatalf("exported %d tables", len(got))
	}
	files := func(table string) string {
		return "read_parquet(" + alb.SQLString(filepath.ToSlash(filepath.Join(out, table, "*", "*.parquet"))) + ", hive_partitioning = true)"
	}
	strs := func(q string) []string {
		t.Helper()
		rows, err := e.db.QueryContext(ctx, q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s *string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			if s != nil {
				out = append(out, *s)
			}
		}
		return out
	}
	count := func(q string) int64 {
		t.Helper()
		var n int64
		if err := e.db.QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}

	// No address is left in any table, whole rows read as text.
	ipv4 := `(^|[^0-9.])[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}($|[^0-9.])`
	for _, x := range got {
		if n := count("SELECT count(*) FROM " + files(x.Table) + " t WHERE regexp_matches(CAST(t AS VARCHAR), " + alb.SQLString(ipv4) + ")"); n != 0 {
			leak := strs("SELECT CAST(t AS VARCHAR) FROM " + files(x.Table) + " t WHERE regexp_matches(CAST(t AS VARCHAR), " + alb.SQLString(ipv4) + ") LIMIT 1")
			t.Errorf("%s: %d rows with an address in them: %v", x.Table, n, leak)
		}
	}

	// The labels are the web UI's: the same address, the same label.
	want := map[string]bool{}
	for _, ip := range strs("SELECT DISTINCT client_ip FROM alb_logs") {
		want[rd.Value(redact.Client, ip)] = true
	}
	labels := strs("SELECT DISTINCT client_ip FROM " + files("alb_logs"))
	if len(labels) != len(want) {
		t.Errorf("%d client labels, want %d", len(labels), len(want))
	}
	for _, l := range labels {
		if !want[l] || !regexp.MustCompile(`^client-[0-9a-f]{8}$`).MatchString(l) {
			t.Errorf("label %q", l)
		}
	}
	// User agents are left out; numbers, times and days stay.
	if uas := strs("SELECT DISTINCT user_agent FROM " + files("alb_logs") + " WHERE user_agent NOT IN ('', '-')"); len(uas) != 1 || uas[0] != redact.Removed {
		t.Errorf("user agents %v", uas)
	}
	if a, b := count("SELECT sum(elb_status_code) + count(DISTINCT time) FROM alb_logs"),
		count("SELECT sum(elb_status_code) + count(DISTINCT time) FROM "+files("alb_logs")); a != b {
		t.Errorf("numbers and times: %d, exported %d", a, b)
	}
	if n := count("SELECT count(*) FROM " + files("alb_logs") + " WHERE request_url LIKE '%?%'"); n != 0 {
		t.Errorf("%d URLs keep a query", n)
	}

	// Nested values keep their type and their rows: a STRUCT of a
	// firewall event, lists of CloudTrail resources and DNS answers, WAF
	// rule groups in JSON. Ones left out whole are NULL.
	for _, c := range []struct{ table, col string }{
		{"network_firewall_logs", "event"},
		{"cloudtrail_logs", "resources"},
		{"resolver_query_logs", "answers"},
		{"waf_logs", "rulegrouplist"},
		{"waf_logs", "labels"},
	} {
		orig := count("SELECT count(" + c.col + ") FROM " + c.table)
		if orig == 0 {
			continue
		}
		if n := count("SELECT count(" + c.col + ") FROM " + files(c.table)); n != orig {
			t.Errorf("%s.%s: %d values, exported %d", c.table, c.col, orig, n)
		}
		tOrig := strs("SELECT DISTINCT typeof(" + c.col + ") FROM " + c.table)
		tOut := strs("SELECT DISTINCT typeof(" + c.col + ") FROM " + files(c.table))
		sort.Strings(tOrig)
		sort.Strings(tOut)
		if strings.Join(tOrig, ";") != strings.Join(tOut, ";") {
			t.Errorf("%s.%s: type %v, exported %v", c.table, c.col, tOrig, tOut)
		}
	}
	for _, c := range []struct{ table, col string }{{"waf_logs", "httprequest"}, {"cloudtrail_logs", "useridentity"}, {"web_logs", "fields"}} {
		if n := count("SELECT count(" + c.col + ") FROM " + files(c.table)); n != 0 {
			t.Errorf("%s.%s: %d values kept", c.table, c.col, n)
		}
	}
	// A firewall event's addresses are labelled inside it as in its
	// columns.
	ev := strs("SELECT event.src_ip FROM " + files("network_firewall_logs") + " WHERE event.src_ip IS NOT NULL LIMIT 5")
	for _, v := range ev {
		if !redact.LabelRe.MatchString(v) {
			t.Errorf("event src_ip %q", v)
		}
	}

	// Without the key there is no redacted export.
	e2 := open(t, Options{Source: dir})
	if _, err := e2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e2.ExportParquet(ctx, ExportOptions{Dir: filepath.Join(t.TempDir(), "x"), Redact: true}); !errors.Is(err, ErrNoRedact) {
		t.Fatalf("no key: %v", err)
	}
}
