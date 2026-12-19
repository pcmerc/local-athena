package engine

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// deploysFixture: four hours of logs from 08:00. Targets .1 and .2 serve
// until a rolling deploy from 10:00 to 10:05 replaces them with .3 and .4;
// .5 joins at 11:00 (scaling out) and .1 comes back at 11:30; .9 gets a
// request every 20 minutes.
func deploysFixture(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	var lines []string
	for m := 0; m < 240; m++ {
		at := base.Add(time.Duration(m) * time.Minute)
		var targets []string
		switch {
		case m < 120:
			targets = []string{"10.0.0.1:80", "10.0.0.2:80"}
		case m < 123:
			targets = []string{"10.0.0.1:80", "10.0.0.3:80"}
		case m < 125:
			targets = []string{"10.0.0.2:80", "10.0.0.3:80", "10.0.0.4:80"}
		default:
			targets = []string{"10.0.0.3:80", "10.0.0.4:80"}
		}
		if m >= 180 {
			targets = append(targets, "10.0.0.5:80")
		}
		if m >= 210 { // back after an hour and a half away
			targets = append(targets, "10.0.0.1:80")
		}
		for i, tgt := range targets {
			for k := 0; k < 3; k++ {
				lines = append(lines, changeLine(at.Add(time.Duration(i*10+k)*time.Second), "198.51.100.1", "app/1", tgt, "/a", 200, 0.05))
			}
		}
		if m%20 == 0 {
			lines = append(lines, changeLine(at.Add(50*time.Second), "198.51.100.1", "app/1", "10.0.0.9:80", "/b", 200, 0.05))
		}
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	e := open(t, Options{Source: dir, Table: "alb_logs", DBPath: filepath.Join(t.TempDir(), "d.duckdb")})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestDeploys(t *testing.T) {
	e := deploysFixture(t)
	ctx := context.Background()
	d, err := e.Dashboard(ctx, DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Deploys) != 3 {
		t.Fatalf("deploys: %+v", d.Deploys)
	}
	dep, scale, back := d.Deploys[0], d.Deploys[1], d.Deploys[2]
	if back.Time != "2026-12-10T11:30:30Z" || back.Label != "Targets added: 1" || back.Added[0] != "10.0.0.1:80" {
		t.Errorf("back: %+v", back)
	}
	if dep.Time != "2026-12-10T10:00:10Z" || dep.Label != "Deploy? 2 targets in, 2 out" ||
		len(dep.Added) != 2 || dep.Added[0] != "10.0.0.3:80" || dep.Added[1] != "10.0.0.4:80" ||
		len(dep.Removed) != 2 || dep.Removed[0] != "10.0.0.1:80" || dep.Removed[1] != "10.0.0.2:80" {
		t.Errorf("deploy: %+v", dep)
	}
	if scale.Time != "2026-12-10T11:00:20Z" || scale.Label != "Targets added: 1" || scale.NRemove != 0 {
		t.Errorf("scaling: %+v", scale)
	}

	// Only what happened in the range; the targets there from the start of
	// the logs, and the one seldom asked, don't count.
	d, err = e.Dashboard(ctx, DashboardRequest{From: "2026-12-10T10:30:00Z", To: "2026-12-10T11:15:00Z"})
	if err != nil || len(d.Deploys) != 1 || d.Deploys[0].Label != "Targets added: 1" {
		t.Errorf("10:30 on: %v %+v", err, d.Deploys)
	}
	d, err = e.Dashboard(ctx, DashboardRequest{From: "2026-12-10T08:00:00Z", To: "2026-12-10T09:00:00Z"})
	if err != nil || len(d.Deploys) != 0 {
		t.Errorf("08:00 to 09:00: %v %+v", err, d.Deploys)
	}
	// Filters other than the load balancer leave them be.
	d, err = e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: DashboardFilter{Status: "5xx"}})
	if err != nil || len(d.Deploys) != 3 {
		t.Errorf("5xx filter: %v %+v", err, d.Deploys)
	}
	d, err = e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: DashboardFilter{Group: "app/other/2"}})
	if err != nil || len(d.Deploys) != 0 {
		t.Errorf("other load balancer: %v %+v", err, d.Deploys)
	}
	d, err = e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: DashboardFilter{Group: "app/lb-a/1"}})
	if err != nil || len(d.Deploys) != 3 {
		t.Errorf("its load balancer: %v %+v", err, d.Deploys)
	}
	// A filter value is only ever a value.
	for _, hostile := range []string{"x' OR '1'='1", `x\' OR 1=1 --`, "app/lb-a/1' --"} {
		d, err = e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: DashboardFilter{Group: hostile}})
		if err != nil || len(d.Deploys) != 0 {
			t.Errorf("group %q: %v %+v", hostile, err, d.Deploys)
		}
	}
}
