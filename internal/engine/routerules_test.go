package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/routes"
)

func TestParseRouteRules(t *testing.T) {
	r, err := ParseAlertRule(" /checkout  p95 > 500ms/10m ")
	if err != nil || r.Route != "/checkout" || r.Text != "/checkout p95>500ms/10m" || r.Metric != "p95" || r.Threshold != 0.5 || r.Window != 10*time.Minute {
		t.Errorf("%+v %v", r, err)
	}
	if r, err := ParseAlertRule("/users/{id} anomaly:5xx"); err != nil || r.Route != "/users/{id}" || r.Text != "/users/{id} anomaly:5xx" {
		t.Errorf("%+v %v", r, err)
	}
	for _, in := range []string{"/checkout", "/checkout stale>20m", "/checkout suspects", "/checkout cpu>1%", "/checkout?x=1 5xx>1%",
		"/a#b 5xx>1%", "/a\x01 5xx>1%", "/" + strings.Repeat("a", 1100) + " 5xx>1%"} {
		if r, err := ParseAlertRule(in); err == nil {
			t.Errorf("%q: no error (%+v)", in, r)
		}
	}
	o, err := ParseSLO("/checkout latency=p95<500ms/7d")
	if err != nil || o.Route != "/checkout" || o.Text != "/checkout latency=p95<500ms/7d" || o.Name != "/checkout latency p95 < 500 ms" {
		t.Errorf("%+v %v", o, err)
	}
	if burn := BurnRules([]SLO{o}); burn[0].Text != "/checkout latency p95 < 500 ms fast burn" {
		t.Errorf("%+v", burn[0])
	}
	for _, in := range []string{"/checkout", "/checkout latency=p95", "/checkout?a availability=99%"} {
		if o, err := ParseSLO(in); err == nil {
			t.Errorf("%q: no error (%+v)", in, o)
		}
	}

	// The route must be one the dashboard shows.
	rs, err := routes.Parse([]byte("/users/{id}\n/static/*\n"))
	if err != nil {
		t.Fatal(err)
	}
	for route, want := range map[string]string{
		"/checkout": "", "/orders/{n}": "", "/x/{uuid}": "", "/orders/7": "/orders/{n}", "/users/{id}": "{id} comes from a routes file",
		"/static/*": "* comes from a routes file",
	} {
		err := checkRuleRoute(route, nil, nil)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("no routes, %s: %v, want %q", route, err, want)
		}
	}
	for route, want := range map[string]string{
		"/users/{id}": "", "/static/*": "", "/orders/{n}": "", "/users/7": "as /users/{id}", "/static/app.js": "as /static/*",
		"/users/{user_id}": "as /users/{id}", "/orders/{id}": "not one of the --routes patterns",
	} {
		err := checkRuleRoute(route, rs, nil)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("routes, %s: %v, want %q", route, err, want)
		}
	}
	bad, _ := ParseAlertRule("/orders/7 5xx>1%")
	if _, err := Open(Options{Source: t.TempDir(), Alerts: []AlertRule{bad}}); err == nil || !strings.Contains(err.Error(), `--alert "/orders/7 5xx>1%": route /orders/7: the dashboard shows these requests as /orders/{n}`) {
		t.Errorf("Open: %v", err)
	}
}

func TestRouteAlerts(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	for i := 0; i < 60; i++ { // 10:00-10:59: fast pages, and a slow, failing checkout
		at := base.Add(time.Duration(i) * time.Minute)
		for k := 0; k < 80; k++ {
			lines = append(lines, albLine(at.Add(time.Duration(k)*500*time.Millisecond), 200, "10.0.0.1:80", "/", 0.010))
		}
		lines = append(lines, albLine(at.Add(40*time.Second), 200, "10.0.0.1:80", fmt.Sprintf("/orders/%d", i), 0.010))
		for k := 0; k < 6; k++ { // a third fail
			st, lat := 200, 0.900
			if k%3 == 2 {
				st, lat = 500, 0.050
			}
			lines = append(lines, albLine(at.Add(time.Duration(41+k)*time.Second), st, "10.0.0.1:80", "/checkout", lat))
		}
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	var rules []AlertRule
	for _, s := range []string{"/checkout p95>500ms/30m", "p95>500ms/30m", "/orders/{n} 5xx>1%/30m", "/checkout 5xx>20%/30m", "/nothing requests<1/30m", "/checkout anomaly"} {
		r, err := ParseAlertRule(s)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	slo, err := ParseSLO("/checkout availability=99%")
	if err != nil {
		t.Fatal(err)
	}
	whole, _ := ParseSLO("availability=99%")
	slos := []SLO{slo, whole}
	e := open(t, Options{Source: dir, Alerts: append(rules, BurnRules(slos)...), SLOs: slos})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	e.checkAlerts(ctx, base.Add(time.Hour))
	byRule := map[string]Alert{}
	for _, a := range e.Alerts() {
		byRule[a.Rule] = a
	}
	// /checkout alone: 4 slow of 6 (p95 0.9 s), a 5xx in 3; the whole
	// table's p95 is fast, as 83 of its 87 requests a minute are.
	if a := byRule["/checkout p95>500ms/30m"]; !a.Firing || a.Value != "p95 900 ms" || a.Detail != "180 timed requests to /checkout in the newest 30 min of logs" {
		t.Errorf("%+v", a)
	}
	if a := byRule["p95>500ms/30m"]; a.Firing {
		t.Errorf("%+v", a)
	}
	if a := byRule["/checkout 5xx>20%/30m"]; !a.Firing || a.Value != "5xx 33.3%" || a.Detail != "60 of 180 requests to /checkout in the newest 30 min of logs" {
		t.Errorf("%+v", a)
	}
	if a := byRule["/orders/{n} 5xx>1%/30m"]; a.Firing || a.Value != "5xx 0.0%" || !strings.Contains(a.Detail, "of 30 requests to /orders/{n}") {
		t.Errorf("%+v", a)
	}
	if a := byRule["/nothing requests<1/30m"]; !a.Firing || a.Detail != "to /nothing in the newest 30 min of logs" {
		t.Errorf("%+v", a)
	}

	if a := byRule["/checkout anomaly"]; a.Error != "" || a.Firing || !strings.Contains(a.Detail, "no normal range") {
		t.Errorf("%+v", a)
	}

	// The route's objective counts its requests alone: a third of them
	// failed, against 2% of all.
	got, err := e.SLOs(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Requests != 360 || got[0].Bad != 120 || got[1].Requests != 5220 || got[1].Bad != 120 || got[0].Name != "/checkout availability 99%" {
		t.Errorf("%+v", got)
	}
	if a := byRule["/checkout availability 99% fast burn"]; !a.Firing || a.Detail != "120 of 360 requests to /checkout with a 5xx in the newest 1 h of logs" {
		t.Errorf("%+v", a)
	}
}
