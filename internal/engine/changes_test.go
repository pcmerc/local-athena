package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// changeLine is an ALB log line with what the "what changed" panel looks at.
func changeLine(at time.Time, client, agent, target, path string, status int, latency float64) string {
	return fmt.Sprintf(`https %s app/lb-a/1 %s:1000 %s 0.001 %.3f 0.000 %d %d 10 100 "GET https://ex.com:443%s HTTP/1.1" "%s" - - arn:tg`,
		at.Format("2006-01-02T15:04:05.000000Z"), client, target, latency, status, status, path, agent)
}

// changesFixture: an hour before (09:00) and the hour on show (10:00).
// Steady traffic on /a and /b across three targets, and a steady 404 on
// /missing, in both. Then, in the hour on show, target 10.0.0.3 starts
// failing slowly at 10:20, a scanner turns up, and a client that used to
// be busy goes quiet.
func changesFixture(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	targets := []string{"10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"}
	var lines []string
	for hour := -1; hour <= 0; hour++ {
		for m := 0; m < 60; m++ {
			at := base.Add(time.Duration(hour)*time.Hour + time.Duration(m)*time.Minute)
			for pi, path := range []string{"/a", "/b"} {
				for ti, tgt := range targets {
					status, lat := 200, 0.05
					if hour == 0 && ti == 2 && m >= 20 {
						status, lat = 503, 1.5
					}
					client := fmt.Sprintf("198.51.100.%d", 1+(m+pi+ti)%10)
					lines = append(lines, changeLine(at.Add(time.Duration(pi*3+ti)*time.Second), client, "app/1", tgt, path, status, lat))
				}
			}
			lines = append(lines, changeLine(at.Add(30*time.Second), "198.51.100.1", "app/1", "10.0.0.1:80", "/missing", 404, 0.01))
			if hour == -1 { // the client that goes quiet
				for i := 0; i < 2; i++ {
					lines = append(lines, changeLine(at.Add(time.Duration(40+i)*time.Second), "198.51.100.200", "batch/2", "10.0.0.1:80", "/a", 200, 0.05))
				}
			} else { // the scanner
				for i := 0; i < 4; i++ {
					lines = append(lines, changeLine(at.Add(time.Duration(45+i)*time.Second), "203.0.113.50", "scanner/1", "10.0.0.2:80", "/wp-login.php", 404, 0.01))
				}
			}
		}
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	e := open(t, Options{Source: dir, Table: "alb_logs", DBPath: filepath.Join(t.TempDir(), "c.duckdb")})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

type changeRow struct{ what, value, change, before, now, impact, key string }

func changeRows(t *testing.T, d *Dashboard) []changeRow {
	t.Helper()
	p := d.Panels["changes"]
	if p == nil {
		t.Fatal("no changes panel")
	}
	var out []changeRow
	for i := range p.Result.Rows {
		out = append(out, changeRow{col(t, p.Result, i, "what"), col(t, p.Result, i, "value"), col(t, p.Result, i, "change"),
			col(t, p.Result, i, "before"), col(t, p.Result, i, "now"), col(t, p.Result, i, "impact"), col(t, p.Result, i, "filter_key")})
	}
	return out
}

func TestChanges(t *testing.T) {
	e := changesFixture(t)
	ctx := context.Background()
	hour := DashboardRequest{From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
	d, err := e.Dashboard(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	rows := changeRows(t, d)
	find := func(key, value, change string) (int, changeRow) {
		for i, r := range rows {
			if r.key == key && r.value == value && strings.HasPrefix(r.change, change) {
				return i, r
			}
		}
		return -1, changeRow{}
	}
	for _, want := range []changeRow{
		{what: "Target", value: "10.0.0.3:80", change: "5xx rate", before: "0.0%", now: "66.7%", impact: "82% of 5xx", key: "target"},
		{what: "Target", value: "10.0.0.3:80", change: "over 0.05 s", before: "0.0%", now: "66.7%", impact: "82% of slow responses", key: "target"},
		{what: "Status", value: "404", change: "responses", before: "60", now: "300", impact: "4.1× as many", key: "status"},
		{what: "Status", value: "503", change: "responses", before: "0", now: "80", impact: "new", key: "status"},
		{what: "Client", value: "203.0.113.50", change: "requests", before: "0", now: "240", impact: "new", key: "client_ip"},
		{what: "User agent", value: "scanner/1", change: "requests", before: "0", now: "240", impact: "new", key: "user_agent"},
		{what: "Path", value: "/wp-login.php", change: "requests", before: "0", now: "240", impact: "new", key: "path"},
		{what: "Client", value: "198.51.100.200", change: "requests", before: "120", now: "0", impact: "stopped", key: "client_ip"},
	} {
		i, got := find(want.key, want.value, want.change)
		want.change = got.change // checked by prefix
		if i < 0 || got != want {
			t.Errorf("want %+v, got %+v", want, got)
		}
	}
	// Steady things don't change; and when one target fails every path fails
	// with it, so the target, not each path, is the news.
	for _, r := range rows {
		if r.value == "/missing" || r.value == "/a" || r.value == "/b" || r.value == "10.0.0.1:80" || r.value == "app/1" || r.value == "lb-a" {
			t.Errorf("steady %+v listed", r)
		}
	}
	if len(rows) > 15 {
		t.Errorf("%d rows", len(rows))
	}

	// Every row is a filter that works.
	for _, r := range rows {
		f := DashboardFilter{}
		switch r.key {
		case "path":
			f.Path = r.value
		case "target":
			f.Target = r.value
		case "client_ip":
			f.ClientIP = r.value
		case "user_agent":
			f.UserAgent = r.value
		case "status":
			f.Status = r.value
		case "group":
			f.Group = r.value
		default:
			t.Fatalf("filter key %q", r.key)
		}
		req := hour
		req.Filter = f
		fd, err := e.Dashboard(ctx, req)
		if err != nil {
			t.Fatalf("%+v: %v", r, err)
		}
		want := r.now
		if strings.HasSuffix(want, "%") {
			continue
		}
		if got := col(t, fd.Panels["totals"].Result, 0, "requests"); want != got {
			t.Errorf("filtered by %+v: %s requests", r, got)
		}
		// A filter takes its own dimension out of the panel.
		for _, fr := range changeRows(t, fd) {
			if fr.key == r.key {
				t.Errorf("filtered by %s, still listed: %+v", r.key, fr)
			}
		}
	}

	// Nothing to compare with: the panel is empty, not an error.
	for _, req := range []DashboardRequest{{Last: -1}, {From: "2026-12-10T09:00:00Z", To: "2026-12-10T10:00:00Z"}} {
		d, err := e.Dashboard(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if rows := changeRows(t, d); len(rows) != 0 {
			t.Errorf("%+v: %v", req, rows)
		}
	}
	// The hour before compared with the one before it: nothing there either.
	// The 404s on /missing are steady, so filtering by them changes nothing.
	d, err = e.Dashboard(ctx, DashboardRequest{From: hour.From, To: hour.To, Filter: DashboardFilter{Path: "/missing"}})
	if err != nil {
		t.Fatal(err)
	}
	if rows := changeRows(t, d); len(rows) != 0 {
		t.Errorf("/missing: %v", rows)
	}
}
