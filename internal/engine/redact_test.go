package engine

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sample"
)

// A row that names its own filter, as the dashboard's lists of logins and of
// what got through do, has its value redacted as what the filter says it is.
func TestRedactedByFilter(t *testing.T) {
	rd := redact.New(bytes.Repeat([]byte{3}, 32))
	e := open(t, Options{Source: t.TempDir(), Redactor: rd})
	var b bytes.Buffer
	if err := e.ExportRedactedCSV(context.Background(), `SELECT * FROM (VALUES
		('user_agent', 'Mozilla/5.0 (Kiosk 7)', 1), ('client_ip', '192.0.2.7', 2), ('path', '/patients/778/chart?name=ann', 3), (NULL, 'plain words', 4)) v(filter_key, value, n)`, "", &b); err != nil {
		t.Fatal(err)
	}
	want := "filter_key,value,n\nuser_agent," + redact.Removed + ",1\nclient_ip," + rd.Value(redact.Client, "192.0.2.7") + ",2\npath,/patients/{n}/chart,3\n,plain words,4\n"
	if b.String() != want {
		t.Errorf("got\n%swant\n%s", b.String(), want)
	}
}

func TestRedacted(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Format: "all", Days: 1, Rows: 800, Seed: 5, Scanners: true}); err != nil {
		t.Fatal(err)
	}
	rd := redact.New(bytes.Repeat([]byte{3}, 32))
	e := open(t, Options{Source: dir, Redactor: rd})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}

	// CSV: every address a label, no query string or user agent, numbers
	// and times as they are.
	q := `SELECT client_ip, request_url, user_agent, elb_status_code, target_ip, time, trace_id FROM alb_logs ORDER BY time LIMIT 300`
	var plain, red bytes.Buffer
	if err := e.ExportCSV(ctx, q, "", &plain); err != nil {
		t.Fatal(err)
	}
	if err := e.ExportRedactedCSV(ctx, q, "", &red); err != nil {
		t.Fatal(err)
	}
	pr, err := csv.NewReader(&plain).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	rr, err := csv.NewReader(bytes.NewReader(red.Bytes())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rr) != len(pr) || len(rr) < 100 || strings.Join(rr[0], ",") != strings.Join(pr[0], ",") {
		t.Fatalf("redacted CSV: %d rows, header %v", len(rr), rr[0])
	}
	label := regexp.MustCompile(`^(client|target)-[0-9a-f]{8}$`)
	queries := 0
	for i := 1; i < len(rr); i++ {
		p, r := pr[i], rr[i]
		if !label.MatchString(r[0]) || r[0] != rd.Value(redact.Client, p[0]) {
			t.Fatalf("row %d client %q (was %q)", i, r[0], p[0])
		}
		if strings.Contains(p[1], "?") {
			queries++
		}
		if strings.ContainsAny(r[1], "?#") || !strings.HasPrefix(r[1], "http") && r[1] != "-" {
			t.Fatalf("row %d url %q", i, r[1])
		}
		if r[2] != redact.Removed && r[2] != "" && r[2] != "-" {
			t.Fatalf("row %d user agent %q", i, r[2])
		}
		if r[3] != p[3] || r[5] != p[5] || r[6] != p[6] {
			t.Fatalf("row %d: status, time or trace changed: %v vs %v", i, r, p)
		}
		if p[4] != "" && p[4] != "-" && !label.MatchString(r[4]) {
			t.Fatalf("row %d target %q", i, r[4])
		}
		for _, v := range []string{p[0], p[4]} {
			if v != "" && v != "-" && bytes.Contains(red.Bytes(), []byte(v+",")) {
				t.Fatalf("%s is in the redacted CSV", v)
			}
		}
	}
	if queries == 0 {
		t.Log("the sample has no query strings in these rows")
	}

	// A dashboard filtered by a label is the one filtered by the value.
	req := DashboardRequest{Table: "alb_logs", Last: -1}
	d, err := e.Dashboard(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	totals := func(f DashboardFilter) string {
		t.Helper()
		r := req
		r.Filter = f
		d, err := e.Dashboard(ctx, r)
		if err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
		return fmt.Sprint(d.Panels["totals"].Result.Rows[0][:3])
	}
	ip := col(t, d.Panels["clients"].Result, 0, "client_ip")
	ua := col(t, d.Panels["user_agents"].Result, 0, "user_agent")
	tg := col(t, d.Panels["targets"].Result, 0, "target")
	for _, c := range []struct{ plain, labelled DashboardFilter }{
		{DashboardFilter{ClientIP: ip}, DashboardFilter{ClientIP: rd.Value(redact.Client, ip)}},
		{DashboardFilter{ClientIP: clientNetwork(ip)}, DashboardFilter{ClientIP: rd.Value(redact.Client, clientNetwork(ip))}},
		{DashboardFilter{UserAgent: ua}, DashboardFilter{UserAgent: rd.AgentLabel(ua)}},
		{DashboardFilter{Target: tg}, DashboardFilter{Target: rd.Value(redact.Target, tg)}},
	} {
		if a, b := totals(c.plain), totals(c.labelled); a != b {
			t.Errorf("%+v: %s, labelled %+v: %s", c.plain, a, c.labelled, b)
		}
	}
	r := req
	for _, l := range []string{"client-00000000", "client-00000000/24", rd.Value(redact.Client, ip) + "/24"} {
		r.Filter.ClientIP = l
		if _, err := e.Dashboard(ctx, r); !errors.Is(err, ErrUnknownLabel) || !strings.Contains(err.Error(), l) {
			t.Errorf("unknown label %s: %v", l, err)
		}
	}
	if one, all := totals(DashboardFilter{ClientIP: ip}), totals(DashboardFilter{ClientIP: clientNetwork(ip)}); one == all {
		t.Errorf("a network has the requests of one of its clients alone: %s", all)
	}
	// The WAF board's client, too.
	wd, err := e.Dashboard(ctx, DashboardRequest{Table: "waf_logs", Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	wip := col(t, wd.Panels["clients"].Result, 0, "client_ip")
	wa := fmt.Sprint(wd.Panels["clients"].Result.Rows[0])
	wl, err := e.Dashboard(ctx, DashboardRequest{Table: "waf_logs", Last: -1, Filter: DashboardFilter{ClientIP: rd.Value(redact.Client, wip)}})
	if err != nil || fmt.Sprint(wl.Panels["clients"].Result.Rows[0]) != wa {
		t.Errorf("WAF label: %v", err)
	}

	// Without the key: no redacted copies, and a label is only text.
	plainE := open(t, Options{Source: dir})
	if _, err := plainE.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if err := plainE.ExportRedactedCSV(ctx, q, "", &bytes.Buffer{}); !errors.Is(err, ErrNoRedact) {
		t.Errorf("no key, CSV: %v", err)
	}
	if _, err := plainE.Dashboard(ctx, r); err != nil {
		t.Errorf("no key, a label: %v", err)
	}

	// curl: the path as a pattern, no query or user agent.
	reqs := d.Panels["requests"].Result
	for i := range reqs.Rows {
		tr := TraceRequest{Table: "alb_logs", ID: col(t, reqs, i, "trace_id")}
		c, err := e.RedactedCurl(ctx, tr)
		if err != nil {
			t.Fatal(err)
		}
		full, _ := e.Curl(ctx, tr)
		if strings.Contains(c.Command, "?") || strings.Contains(c.Command, " -A ") || !strings.HasPrefix(c.Notes[0], "Redacted:") {
			t.Errorf("redacted curl: %s %v", c.Command, c.Notes)
		}
		if !strings.Contains(full.Command, " -A ") {
			t.Errorf("curl: %s", full.Command)
		}
	}
	if _, err := plainE.RedactedCurl(ctx, TraceRequest{Table: "alb_logs", ID: col(t, reqs, 0, "trace_id")}); !errors.Is(err, ErrNoRedact) {
		t.Errorf("no key, curl: %v", err)
	}

	// A trace by time and a client's label, for logs without IDs.
	wd, err = e.Dashboard(ctx, DashboardRequest{Table: "web_logs", Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	wr := wd.Panels["requests"].Result
	at, client := col(t, wr, 0, "time"), col(t, wr, 0, "client_ip")
	tr, err := e.Trace(ctx, TraceRequest{Table: "web_logs", Time: at, Client: rd.Value(redact.Client, client)})
	if err != nil || tr.Client != client {
		t.Fatalf("trace by label: %v", err)
	}
	if _, err := e.Trace(ctx, TraceRequest{Table: "web_logs", Time: at, Client: "client-00000000"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("trace by an unknown label: %v", err)
	}
}
