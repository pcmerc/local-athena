package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseAnomalyRule(t *testing.T) {
	for in, want := range map[string]struct {
		text string
		win  time.Duration
	}{
		"anomaly":                 {"anomaly", 15 * time.Minute},
		" Anomaly / 15m ":         {"anomaly", 15 * time.Minute},
		"anomaly/30m":             {"anomaly/30m", 30 * time.Minute},
		"anomaly:5xx":             {"anomaly:5xx", 15 * time.Minute},
		"ANOMALY:P95/1h":          {"anomaly:p95/1h", time.Hour},
		"anomaly : requests / 5m": {"anomaly:requests/5m", 5 * time.Minute},
	} {
		r, err := ParseAlertRule(in)
		if err != nil || r.Text != want.text || r.Window != want.win || r.Metric != "anomaly" || !r.Above {
			t.Errorf("%q: %+v %v", in, r, err)
		}
	}
	for _, in := range []string{"anomaly:4xx", "anomaly/7m", "anomaly/0m", "anomaly/25h", "anomaly/2m", "anomalyx", "anomaly:p95>2s", "anomaly:"} {
		if r, err := ParseAlertRule(in); err == nil {
			t.Errorf("%q: no error (%+v)", in, r)
		}
	}
}

// anomalyLogs writes eight days of 10:00-11:00, a request every 6 seconds
// (50 each 5 minutes, 1 in 50 a 500), with earlier days before the last;
// on the last day, from 10:30 to 10:45 (or 10:40, short), odd says what
// each request is instead, and the logs end at 10:47.
func anomalyLogs(t *testing.T, earlier int, short bool, odd func(at time.Time, i int) []string) string {
	t.Helper()
	dir := t.TempDir()
	last := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	for d := earlier; d >= 0; d-- {
		day := last.AddDate(0, 0, -d)
		var lines []string
		for i := 0; i < 600; i++ {
			at := day.Add(10*time.Hour + time.Duration(i)*6*time.Second)
			if d == 0 && at.After(day.Add(10*time.Hour+47*time.Minute)) {
				break
			}
			from := day.Add(10*time.Hour + 30*time.Minute)
			if short {
				from = day.Add(10*time.Hour + 40*time.Minute)
			}
			if d == 0 && !at.Before(from) && at.Before(day.Add(10*time.Hour+45*time.Minute)) {
				lines = append(lines, odd(at, i)...)
				continue
			}
			status := 200
			if i%50 == 7 {
				status = 500
			}
			lines = append(lines, albLine(at, status, "10.0.0.1:80", "/", 0.05+0.01*float64(i%11)))
		}
		writeGz(t, filepath.Join(dir, day.Format("2006/01/02")+"/a.log.gz"), lines...)
	}
	return dir
}

func TestAnomalyAlerts(t *testing.T) {
	ok := func(at time.Time, i int) []string {
		return []string{albLine(at, 200, "10.0.0.1:80", "/", 0.05+0.01*float64(i%11))}
	}
	errs := func(at time.Time, i int) []string {
		if i%5 < 2 { // 40% 502s from the load balancer
			return []string{albLine(at, 502, "", "/", 0)}
		}
		return ok(at, i)
	}
	slow := func(at time.Time, i int) []string {
		return []string{albLine(at, 200, "10.0.0.1:80", "/", 2+0.01*float64(i%7))}
	}
	drop := func(at time.Time, i int) []string {
		if i%10 == 0 {
			return ok(at, i)
		}
		return nil
	}
	spike := func(at time.Time, i int) []string {
		return append(ok(at, i), append(ok(at.Add(time.Second), i), ok(at.Add(2*time.Second), i)...)...)
	}
	rules := []string{"anomaly", "anomaly:5xx", "anomaly:p95", "anomaly:requests", "anomaly:5xx/5m"}
	for _, c := range []struct {
		name    string
		earlier int
		short   bool
		odd     func(time.Time, int) []string
		firing  string // the rules that fire
		message string // the first alert's
	}{
		{"5xx", 7, false, errs, "anomaly anomaly:5xx anomaly:5xx/5m",
			"Alert anomaly: 5xx 40.0% (normal up to 2.0%), outside the normal range for 15 min (the newest 15 min of logs, to 10:45 UTC, against the same time on the previous 7 days) in alb_logs"},
		{"slow", 7, false, slow, "anomaly anomaly:p95",
			"Alert anomaly: p95 up to 2.06 s (normal up to 150 ms), outside the normal range for 15 min (the newest 15 min of logs, to 10:45 UTC, against the same time on the previous 7 days) in alb_logs"},
		{"drop", 7, false, drop, "anomaly anomaly:requests",
			"Alert anomaly: 15 requests (normal 150-150), outside the normal range for 15 min (the newest 15 min of logs, to 10:45 UTC, against the same time on the previous 7 days) in alb_logs"},
		// More traffic alone is no alert, unless asked for.
		{"spike", 7, false, spike, "anomaly:requests",
			"Alert anomaly:requests: 450 requests (normal 150-150), outside the normal range for 15 min (the newest 15 min of logs, to 10:45 UTC, against the same time on the previous 7 days) in alb_logs"},
		// Five minutes of errors is not fifteen.
		{"short", 7, true, errs, "anomaly:5xx/5m", ""},
		// Three earlier days are enough; two are not.
		{"3 days", 3, false, errs, "anomaly anomaly:5xx anomaly:5xx/5m", ""},
		{"2 days", 2, false, errs, "", ""},
	} {
		dir := anomalyLogs(t, c.earlier, c.short, c.odd)
		e := open(t, Options{Source: dir})
		ctx := context.Background()
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		for _, s := range rules {
			r, err := ParseAlertRule(s)
			if err != nil {
				t.Fatal(err)
			}
			e.opts.Alerts = append(e.opts.Alerts, r)
		}
		changes := e.checkAlerts(ctx, time.Date(2026, 12, 8, 10, 48, 0, 0, time.UTC))
		var firing []string
		for _, ch := range changes {
			if ch.Firing {
				firing = append(firing, ch.Rule)
			}
		}
		if strings.Join(firing, " ") != c.firing {
			t.Errorf("%s: firing %v, want %s", c.name, firing, c.firing)
			for _, a := range e.Alerts() {
				t.Logf("  %s: %s (%s) %s", a.Rule, a.Value, a.Detail, a.Error)
			}
		}
		if c.message != "" && (len(changes) == 0 || changes[0].Message != c.message) {
			t.Errorf("%s: message %q\nwant %q", c.name, fmt.Sprint(changes), c.message)
		}
		if c.name == "2 days" {
			for _, a := range e.Alerts() {
				if a.Value != "" || !strings.Contains(a.Detail, "needs logs from 3 earlier days") || a.Error != "" {
					t.Errorf("too little history: %+v", a)
				}
			}
		}
		if c.name == "5xx" {
			for _, a := range e.Alerts() {
				if a.Rule == "anomaly:p95" && (a.Firing || a.Value != "150 requests, within the normal range") {
					t.Errorf("p95 within range: %+v", a)
				}
			}
		}
		e.Close()
	}
}
