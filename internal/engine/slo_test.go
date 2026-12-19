package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseSLO(t *testing.T) {
	for in, want := range map[string]SLO{
		"availability=99.9%":        {Text: "availability=99.9%/30d", Name: "availability 99.9%", Kind: "availability", Target: 99.9, PeriodDays: 30, Period: 30 * 24 * time.Hour},
		" Availability = 99.5% /7d": {Text: "availability=99.5%/7d", Name: "availability 99.5%", Kind: "availability", Target: 99.5, PeriodDays: 7, Period: 7 * 24 * time.Hour},
		"latency=p95<500ms":         {Text: "latency=p95<500ms/30d", Name: "latency p95 < 500 ms", Kind: "latency", Target: 95, Threshold: 0.5, PeriodDays: 30, Period: 30 * 24 * time.Hour},
		"latency=99%<1.5s/48h":      {Text: "latency=99%<1.5s/48h", Name: "latency p99 < 1.50 s", Kind: "latency", Target: 99, Threshold: 1.5, PeriodDays: 2, Period: 48 * time.Hour},
	} {
		got, err := ParseSLO(in)
		if err != nil || got != want {
			t.Errorf("%q: %+v %v, want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "availability", "availability=100%", "availability=0%", "availability=99.9", "availability=p99",
		"availability=99%<1s", "latency=p95", "latency=p95<0ms", "latency=p100<1s", "uptime=99%", "availability=99%/12h",
		"availability=99%/91d", "availability=99%/7w", "availability=99%'; DROP TABLE alb_logs; --", "latency=p95<1e999s"} {
		if s, err := ParseSLO(in); err == nil {
			t.Errorf("%q: no error (%+v)", in, s)
		}
	}
}

// sloFixture: two days of OK requests every 30 s (every tenth one slow),
// then thirty 502s in the last five minutes.
func sloFixture(t *testing.T, slos ...string) (*Engine, time.Time) {
	t.Helper()
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	var lines []string
	for i := 0; i < 5760; i++ {
		lat := 0.1
		if i%10 == 0 {
			lat = 0.9
		}
		lines = append(lines, albLine(base.Add(time.Duration(i)*30*time.Second), 200, "10.0.0.1:80", "/", lat))
	}
	for j := 0; j < 30; j++ {
		lines = append(lines, albLine(base.Add(47*time.Hour+55*time.Minute+time.Duration(j)*10*time.Second), 502, "", "/checkout", 0))
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	o := Options{Source: dir}
	for _, s := range slos {
		v, err := ParseSLO(s)
		if err != nil {
			t.Fatal(err)
		}
		o.SLOs = append(o.SLOs, v)
	}
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e, base.Add(47*time.Hour + 59*time.Minute + 50*time.Second)
}

func TestSLOStatus(t *testing.T) {
	e, newest := sloFixture(t, "availability=99.9%", "latency=p85<500ms", "availability=99%/1d")
	ctx := context.Background()
	sts, err := e.SLOs(ctx, "")
	if err != nil || len(sts) != 3 {
		t.Fatalf("%v %+v", err, sts)
	}
	a := sts[0]
	if a.Requests != 5790 || a.Bad != 30 || a.State != "fast burn" || a.To != newest.Format(time.RFC3339) || a.From != "2026-12-10T00:00:00Z" {
		t.Errorf("availability: %+v", a)
	}
	if a.BudgetLeft == nil || *a.BudgetLeft > -400 || *a.BudgetLeft < -420 { // 30 bad of 5.79 allowed
		t.Errorf("budget left: %v", *a.BudgetLeft)
	}
	// Burn: 30 of 40 in 5 min, of 90 in 30 min, of 150 in 1 h, of 750 in 6 h.
	want := map[string][2]int64{"5 min": {40, 30}, "30 min": {90, 30}, "1 h": {150, 30}, "6 h": {750, 30}}
	for _, b := range a.Burn {
		if w := want[b.Window]; b.Requests != w[0] || b.Bad != w[1] || b.Rate == nil {
			t.Errorf("burn %s: %+v", b.Window, b)
		}
	}
	if r := *a.Burn[2].Rate; r < 199.9 || r > 200.1 { // 20% bad / 0.1% budget
		t.Errorf("1 h burn %v", r)
	}

	// Latency: one in ten timed requests is slow, the 502s aren't timed.
	l := sts[1]
	if l.Requests != 5760 || l.Bad != 576 || l.State != "ok" || l.BudgetLeft == nil || int(*l.BudgetLeft+0.5) != 33 {
		t.Errorf("latency: %+v left %v", l, l.BudgetLeft)
	}
	if l.Good == nil || *l.Good != 90 {
		t.Errorf("latency good: %v", l.Good)
	}
	// A 1-day period holds the newest day only.
	if d := sts[2]; d.Requests != 2880+30-1 && d.Requests != 2880+30 {
		t.Errorf("1 day: %d requests", d.Requests)
	}

	// The dashboard carries them, for its table, whatever the filters.
	dash, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: DashboardFilter{Status: "2xx"}})
	if err != nil {
		t.Fatalf("dashboard: %v", err)
	}
	if len(dash.SLOs) != 3 || dash.SLOs[0].Bad != 30 {
		t.Errorf("dashboard: %+v", dash.SLOs)
	}
}

func TestBurnAlerts(t *testing.T) {
	e, newest := sloFixture(t, "availability=99.9%", "latency=p85<500ms")
	e.opts.Alerts = BurnRules(e.opts.SLOs)
	if len(e.opts.Alerts) != 4 || e.opts.Alerts[0].Text != "availability 99.9% fast burn" || e.opts.Alerts[3].Text != "latency p85 < 500 ms slow burn" {
		t.Fatalf("rules: %+v", e.opts.Alerts)
	}
	changes := e.checkAlerts(context.Background(), newest.Add(time.Minute))
	var got []string
	for _, c := range changes {
		got = append(got, c.Message)
	}
	want := []string{
		"Alert availability 99.9% fast burn: error budget burning 200x over 1 h, 750x over 5 min, over 14.4x (30 of 150 requests with a 5xx in the newest 1 h of logs) in alb_logs",
		"Alert availability 99.9% slow burn: error budget burning 40x over 6 h, 333x over 30 min, over 6x (30 of 750 requests with a 5xx in the newest 6 h of logs) in alb_logs",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("changes:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Latency is within budget. Its fast burn can't say: 10 timed requests
	// in the newest 5 minutes are too few.
	for _, a := range e.Alerts() {
		switch a.Rule {
		case "latency p85 < 500 ms fast burn":
			if a.Firing || a.Value != "" {
				t.Errorf("%+v", a)
			}
		case "latency p85 < 500 ms slow burn":
			if a.Firing || a.Value != "error budget burning 0.7x over 6 h, 0.7x over 30 min" {
				t.Errorf("%+v", a)
			}
		}
	}
}
