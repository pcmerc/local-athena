package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

// panelOf is a panel's rows, these columns of them, one a line.
func panelOf(t *testing.T, d *Dashboard, panel string, cols ...string) string {
	t.Helper()
	p := d.Panels[panel]
	if p == nil {
		return "no panel"
	}
	var out []string
	for i := range p.Result.Rows {
		var vals []string
		for _, c := range cols {
			vals = append(vals, col(t, p.Result, i, c))
		}
		out = append(out, strings.Join(vals, " "))
	}
	return strings.Join(out, "\n")
}

func guardBoard(t *testing.T, e *Engine, table string) *Dashboard {
	t.Helper()
	d, err := e.Dashboard(context.Background(), DashboardRequest{Table: table, From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCloseFinding(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "x.closed.json")
	e := guardFixture(t, Options{ClosedPath: path, Alerts: []AlertRule{mustRule(t, "guardduty findings/24h"), mustRule(t, "guardduty high>3/1h"), mustRule(t, "suspects/24h")}})
	for id, want := range map[string]error{"nothing": ErrNoFinding, "": ErrNoFinding} {
		if _, err := e.CloseFinding(ctx, ClosingInput{ID: id}); !errors.Is(err, want) {
			t.Errorf("closing %q: %v", id, err)
		}
	}
	if _, err := e.CloseFinding(ctx, ClosingInput{ID: "keys", Note: strings.Repeat("x", MaxSilenceNote+1)}); !errors.Is(err, ErrClosingNote) {
		t.Errorf("a long note: %v", err)
	}
	if err := e.ReopenFinding(ctx, "keys"); !errors.Is(err, ErrNotClosed) {
		t.Errorf("opening an open one: %v", err)
	}
	suspects := func() string { return panelOf(t, guardBoard(t, e, "alb_logs"), "suspects", "client_ip", "risk") }
	if got := suspects(); got != "10.1.1.1 30\n10.1.1.2 30" {
		t.Fatalf("suspects before:\n%s", got)
	}
	gen := e.Status().Generation
	c, err := e.CloseFinding(ctx, ClosingInput{ID: "arn:aws:guardduty:us-east-1:111111111111:detector/d1/finding/keys", Note: " our own\npen test ", Keep: true})
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != "keys" || c.Level != "high" || c.Note != "our own pen test" || !c.Keep {
		t.Errorf("%+v", c)
	}
	if e.Status().Generation <= gen {
		t.Error("open pages aren't told")
	}
	d := guardBoard(t, e, "guardduty_findings")
	if got := panelOf(t, d, "totals", "findings", "high", "closed"); got != "5 3 2" {
		t.Errorf("totals: %s", got)
	}
	if got, want := panelOf(t, d, "closed", "event", "closed_as", "closed", "closed_note", "id"),
		"UnauthorizedAccess:IAMUser/MaliciousIPCaller closed here "+strings.Replace(strings.TrimSuffix(c.Time, "Z"), "T", " ", 1)+" our own pen test keys\nRecon:EC2/PortProbeUnprotectedPort archived <nil> <nil> old"; got != want {
		t.Errorf("closed:\n%s\nwant\n%s", got, want)
	}
	if got := panelOf(t, d, "actors", "actor"); got != "" {
		t.Errorf("who it names: %s", got)
	}
	if got := suspects(); got != "10.1.1.1 30" {
		t.Errorf("suspects:\n%s", got)
	}
	v, err := e.ClientView(ctx, ClientRequest{Client: "10.1.1.2"})
	if err != nil || len(v.Findings) != 1 || v.Findings[0].Closed != 2 {
		t.Errorf("client: %v %+v", err, v.Findings)
	}
	for _, c := range e.checkAlerts(ctx, time.Now()) {
		if c.Firing && (strings.Contains(c.Message, "MaliciousIPCaller") || strings.Contains(c.Rule, "high") || strings.Contains(c.Message, "10.1.1.2")) {
			t.Errorf("an alert of it: %s", c.Message)
		}
	}
	dg, err := e.Digest(ctx, guardT0, guardT0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(dg.Lines(), "\n"); strings.Contains(got, "MaliciousIPCaller") || !strings.Contains(got, "5 findings · 3 high or critical") {
		t.Errorf("digest:\n%s", got)
	}

	// It is closed in the next run too, and nothing of what it says is in
	// the file.
	b, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(b), "Jane") || strings.Contains(string(b), "Malicious") {
		t.Errorf("%v\n%s", err, b)
	}
	if fi, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0) {
		t.Errorf("%v %v", fi.Mode(), err)
	}
	e2 := guardFixture(t, Options{ClosedPath: path})
	if got := panelOf(t, guardBoard(t, e2, "guardduty_findings"), "totals", "findings"); got != "5" {
		t.Errorf("the next run has %s findings", got)
	}
	if err := e2.ReopenFinding(ctx, "keys"); err != nil {
		t.Fatal(err)
	}
	if got := panelOf(t, guardBoard(t, e2, "guardduty_findings"), "totals", "findings", "closed"); got != "6 1" {
		t.Errorf("open again: %s", got)
	}
	if l := e2.Closings(); len(l) != 0 {
		t.Errorf("%+v", l)
	}
}

func TestFindingClosed(t *testing.T) {
	at := guardT0
	c := closings{
		"a":            {ID: "a", Level: "medium", at: at},
		"b":            {ID: "b", Level: "medium", Keep: true, at: at},
		"arn:aws:x::1": {ID: "arn:aws:x::1", Level: "critical", at: at},
	}
	for _, x := range []struct {
		id, level string
		seen      time.Time
		want      bool
	}{
		{"a", "medium", at.Add(-time.Hour), true},
		{"a", "low", at, true},
		{"a", "medium", at.Add(time.Second), false}, // seen again
		{"a", "high", at.Add(-time.Hour), false},    // more serious
		{"b", "medium", at.Add(time.Hour), true},
		{"b", "critical", at.Add(-time.Hour), false},
		{"arn:aws:guardduty:us-east-1:111111111111:detector/d1/finding/a", "medium", at, true},
		{"arn:aws:x::1", "critical", at, true},
		{"c", "low", at, false},
	} {
		if got := c.closed(x.id, x.level, x.seen); got != x.want {
			t.Errorf("%+v: %v", x, got)
		}
	}
}

func TestClosingsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.closed.json")
	if err := os.WriteFile(path, []byte("{nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := guardFixture(t, Options{ClosedPath: path})
	if e.ClosedProblem() == "" {
		t.Error("nothing says it can't be read")
	}
	if _, err := e.CloseFinding(context.Background(), ClosingInput{ID: "keys"}); err == nil || !strings.Contains(err.Error(), "can't read") {
		t.Errorf("closing: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "{nope" {
		t.Errorf("overwritten: %s", b)
	}
	good := `{"id":"a","level":"high","time":"2026-12-10T10:00:00Z","note":"n"}`
	for _, bad := range []string{`{"id":"","level":"high","time":"2026-12-10T10:00:00Z"}`, `{"id":"b","level":"dire","time":"2026-12-10T10:00:00Z"}`,
		`{"id":"b","level":"high","time":"noon"}`, good, `{"id":"b","level":"high","time":"2026-12-10T10:00:00Z","note":"` + strings.Repeat("x", 300) + `"}`} {
		list, n, err := parseClosings([]byte(`{"closed":[` + good + `,` + bad + `]}`))
		if err != nil || n != 1 || len(list) != 1 || list[0].ID != "a" {
			t.Errorf("%s: %+v %d %v", bad, list, n, err)
		}
	}
	if _, err := (guardFixture(t, Options{})).CloseFinding(context.Background(), ClosingInput{ID: "keys"}); err == nil {
		t.Error("closed with nowhere to save it")
	}
}

// Closed findings go into the encrypted cache and out of it again, as the
// silences do.
func TestClosingsSealed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	plain, enc := filepath.Join(dir, "x.closed.json"), filepath.Join(dir, "x.closed.sealed")
	key, err := sealed.NewKey(strings.Repeat("k", 40), "events")
	if err != nil {
		t.Fatal(err)
	}
	e := guardFixture(t, Options{ClosedPath: plain})
	if _, err := e.CloseFinding(ctx, ClosingInput{ID: "keys", Note: "a secret note"}); err != nil {
		t.Fatal(err)
	}
	e = guardFixture(t, Options{ClosedPath: enc, ClosedWere: plain, EventsKey: key})
	if got := e.TakenOver(); got.Closed != 1 || got.Problem != "" {
		t.Errorf("%+v", got)
	}
	if _, err := os.Stat(plain); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the plain file: %v", err)
	}
	if b, err := os.ReadFile(enc); err != nil || strings.Contains(string(b), "secret") {
		t.Errorf("%v %s", err, b)
	}
	if _, err := e.CloseFinding(ctx, ClosingInput{ID: "c2"}); err != nil {
		t.Fatal(err)
	}
	e = guardFixture(t, Options{ClosedPath: enc, EventsKey: key})
	if l := e.Closings(); len(l) != 2 || e.ClosedProblem() != "" {
		t.Errorf("%+v %s", l, e.ClosedProblem())
	}
	// One more in a plain file is put together with them.
	if e = guardFixture(t, Options{ClosedPath: plain}); true {
		if _, err := e.CloseFinding(ctx, ClosingInput{ID: "brute"}); err != nil {
			t.Fatal(err)
		}
	}
	u, err := UnsealNotes(enc, sealed.Keys{key}, false, time.Now())
	if err != nil || u.Done != 1 || len(u.Left) > 0 {
		t.Fatalf("%+v %v", u, err)
	}
	e = guardFixture(t, Options{ClosedPath: plain})
	var ids []string
	for _, c := range e.Closings() {
		ids = append(ids, c.ID)
	}
	if len(ids) != 3 {
		t.Errorf("%v", ids)
	}
}
