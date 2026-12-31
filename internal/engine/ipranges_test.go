package engine

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/ipranges"
	"github.com/pcmerc/local-athena/internal/sample"
)

// rangesFixture: Google's crawler list with the sample's real Googlebot,
// and AWS's with the fake one's address, in the publishers' formats.
func rangesFixture(t *testing.T) *ipranges.Set {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{
		"googlebot": `{"creationTime":"2026-12-01T00:00:00","prefixes":[{"ipv4Prefix":"66.249.66.0/27"}]}`,
		"aws": `{"createDate":"2026-12-01-00-00-00","prefixes":[{"ip_prefix":"3.80.0.0/12","region":"us-east-1","service":"AMAZON"},
		  {"ip_prefix":"3.80.0.0/12","region":"us-east-1","service":"EC2"}],"ipv6_prefixes":[]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := ipranges.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestIPRanges(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 3000, Seed: 5, Scanners: true}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Without the lists the functions say how to get them, and nothing is
	// flagged for what it claims.
	plain := open(t, Options{Source: dir})
	if _, err := plain.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Query(ctx, "SELECT ip_cloud('3.88.14.201')", 10, ""); err == nil || !strings.Contains(err.Error(), "ipranges download") {
		t.Errorf("no lists: %v", err)
	}
	d, err := plain.Dashboard(ctx, DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(colValues(d.Panels["suspects"].Result, "client_ip"), " "), "3.88.14.201") {
		t.Error("fake crawler flagged without the lists")
	}
	if plain.Info().IPRanges != nil {
		t.Error("info without lists")
	}

	e := open(t, Options{Source: dir, IPRanges: rangesFixture(t)})
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	row := one(t, e, `SELECT ip_cloud('3.88.14.201:443'), ip_crawler('66.249.66.1'), ip_crawler('3.88.14.201'),
	  fake_bot('Googlebot/2.1', '3.88.14.201'), fake_bot('Googlebot/2.1', '66.249.66.1'), fake_bot('curl/8', '3.88.14.201'), ip_cloud(NULL)`)
	if row[0] != "AWS EC2 us-east-1" || row[1] != "Google" || row[2] != nil || row[3] != "Googlebot" || row[4] != nil || row[5] != nil || row[6] != nil {
		t.Errorf("functions: %v", row)
	}
	d, err = e.Dashboard(ctx, DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	sus := d.Panels["suspects"].Result
	found := false
	for i := range sus.Rows {
		switch col(t, sus, i, "client_ip") {
		case "3.88.14.201":
			found = true
			if w := col(t, sus, i, "why"); w != "says it is Googlebot but isn't (from AWS EC2 us-east-1)" || col(t, sus, i, "cloud") != "AWS EC2 us-east-1" {
				t.Errorf("fake: %s", w)
			}
		case "66.249.66.1":
			t.Error("the real Googlebot is flagged")
		}
	}
	if !found {
		t.Errorf("fake crawler not flagged: %v", sus.Rows)
	}
	cl := d.Panels["clients"].Result
	if cl.Columns[len(cl.Columns)-1] != "cloud" {
		t.Errorf("clients: %v", cl.Columns)
	}
	if in := e.Info().IPRanges; in == nil || len(in.Lists) != 2 || len(in.Functions) != 3 {
		t.Errorf("info: %+v", in)
	}
	// Sample queries over the lists, and they run.
	var names []string
	for _, sm := range e.Samples() {
		if strings.Contains(sm.Name, "crawlers") || strings.Contains(sm.Name, "clouds") {
			names = append(names, sm.Name)
			r, err := e.Query(ctx, sm.SQL, 100, "")
			if err != nil || len(r.Rows) == 0 {
				t.Errorf("%s: %v %v", sm.Name, err, r)
			} else if sm.Name == "Fake crawlers" && (col(t, r, 0, "client_ip") != "3.88.14.201" || col(t, r, 0, "cloud") != "AWS EC2 us-east-1") {
				t.Errorf("fake crawlers: %v", r.Rows)
			}
		}
	}
	if strings.Join(names, ",") != "Fake crawlers,Requests from clouds" {
		t.Errorf("samples: %v", names)
	}
	for _, sm := range plain.Samples() {
		if strings.Contains(sm.Name, "crawlers") {
			t.Error("fake crawlers sample without the lists")
		}
	}
	// A trace of one of its requests says so; the real one's doesn't.
	for ip, want := range map[string][3]string{"3.88.14.201": {"AWS EC2 us-east-1", "", "Googlebot"}, "66.249.66.1": {"", "Google", ""}} {
		id := one(t, e, "SELECT trace_id FROM alb_logs WHERE client_ip = '"+ip+"' LIMIT 1")[0].(string)
		tr, err := e.Trace(ctx, TraceRequest{ID: id})
		if err != nil || tr.ClientCloud != want[0] || tr.ClientCrawler != want[1] || tr.FakeBot != want[2] {
			t.Errorf("trace %s: %v %q %q %q", ip, err, tr.ClientCloud, tr.ClientCrawler, tr.FakeBot)
		}
	}
	// The blocklist takes the fake crawler too.
	b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: DashboardRequest{Last: -1}})
	if err != nil || !strings.Contains(strings.Join(b.IPv4, " "), "3.88.14.201/32") {
		t.Errorf("blocklist: %v %v", err, b)
	}
	// And the suspects alert rule tells of it, by what it claims and where
	// it is from.
	tbl := e.tablesNow()[0]
	for _, t2 := range e.tablesNow() {
		if t2.name == "alb_logs" {
			tbl = t2
		}
	}
	list, err := e.suspectsIn(ctx, tbl, time.Unix(0, 0), time.Now(), true)
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, s := range list {
		texts = append(texts, s.String())
	}
	if !slices.Contains(texts, "3.88.14.201 (fake Googlebot from AWS EC2 us-east-1)") {
		t.Errorf("suspects rule: %q", texts)
	}
}

func colValues(r *Result, name string) []string {
	var out []string
	for i := range r.Rows {
		if v := cell(r, i, name); v != nil {
			out = append(out, v.(string))
		}
	}
	return out
}

// Every HTTP format's crawler and cloud sample queries run.
func TestIPRangesSamplesEveryFormat(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Format: "all", Days: 1, Rows: 1500, Seed: 2}); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir, IPRanges: rangesFixture(t)})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, sm := range e.Samples() {
		if !strings.HasSuffix(sm.Name, "Fake crawlers") && !strings.HasSuffix(sm.Name, "Requests from clouds") {
			continue
		}
		n++
		if _, err := e.Query(context.Background(), sm.SQL, 100, ""); err != nil {
			t.Errorf("%s: %v", sm.Name, err)
		}
	}
	if n < 12 {
		t.Errorf("%d samples", n)
	}
}
