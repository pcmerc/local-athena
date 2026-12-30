package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// pickText is a pick's counts and what is in it, a line each.
func pickText(p *PickedFindings) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d %d serious %d threats %d types %d resources %d accounts", p.Findings, p.Serious, p.Threats, p.Types, p.Resources, p.Accounts)
	for _, k := range p.Kinds {
		fmt.Fprintf(&b, " %s:%d", k.Kind, k.Findings)
	}
	for _, f := range p.List {
		fmt.Fprintf(&b, "\n%s %s %s", f.Level, f.Type, f.Resource)
	}
	return b.String()
}

func TestPickFindings(t *testing.T) {
	ctx := context.Background()
	e := hubFixture(t, Options{ClosedPath: filepath.Join(t.TempDir(), "c.json")}, nil)
	for _, c := range []struct {
		pick FindingPick
		want string
	}{
		{FindingPick{}, "9"},
		{FindingPick{Table: "securityhub_findings"}, "9"},
		{FindingPick{Table: "guardduty_findings"}, "0"},
		{FindingPick{Type: "CVE-2026-1111"}, "2 2 serious 0 threats 1 types 2 resources 1 accounts vulnerability:2\ncritical CVE-2026-1111 i-1\ncritical CVE-2026-1111 i-2"},
		{FindingPick{Type: "CVE-2026-1111", Resource: "i-2"}, "1 1 serious 0 threats 1 types 1 resources 1 accounts vulnerability:1\ncritical CVE-2026-1111 i-2"},
		{FindingPick{Kind: "threat", Levels: []string{"medium", "low"}}, "1 0 serious 1 threats 1 types 1 resources 1 accounts threat:1\nmedium UnauthorizedAccess:EC2/SSHBruteForce i-1"},
		{FindingPick{IDs: []string{"arn:aws:guardduty:us-east-1:111111111111:detector/d1/finding/brute", "none"}}, "1 0 serious 1 threats"},
		{FindingPick{Type: "no such"}, "0"},
		{FindingPick{Type: "' OR 1=1 --"}, "0"},
	} {
		p, err := e.PickFindings(ctx, c.pick, false)
		if err != nil {
			t.Errorf("%+v: %v", c.pick, err)
		} else if got := pickText(p); !strings.HasPrefix(got, c.want) {
			t.Errorf("%+v:\n%s\nwant\n%s", c.pick, got, c.want)
		}
	}
	for _, c := range []struct {
		pick FindingPick
		want string
	}{
		{FindingPick{Kind: "dire"}, "a kind of finding is one of: threat, sensitive data"},
		{FindingPick{Levels: []string{"dire"}}, "a severity is one of: informational, low"},
		{FindingPick{IDs: []string{""}}, "no such finding"},
		{FindingPick{IDs: make([]string, maxPickIDs+1)}, "name up to 1000"},
		{FindingPick{Resource: "bucket-{hidden}"}, "hidden in these logs"},
	} {
		if _, err := e.PickFindings(ctx, c.pick, false); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c.pick, err)
		}
	}
}

func TestCloseFindings(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "c.json")
	e := hubFixture(t, Options{ClosedPath: path}, nil)
	totals := func(e *Engine) string {
		return panelOf(t, guardBoard(t, e, "securityhub_findings"), "totals", "findings", "closed", "threats", "vulnerabilities")
	}
	if got := totals(e); got != "9 2 2 3" {
		t.Fatalf("before: %s", got)
	}
	pick := FindingPick{Type: "CVE-2026-1111"}
	p, err := e.PickFindings(ctx, pick, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		pick        FindingPick
		check, note string
		want        error
	}{
		{FindingPick{}, p.Check, "", ErrPick},
		{pick, "", "", ErrPickChanged},
		{FindingPick{Resource: "i-1"}, p.Check, "", ErrPickChanged},
		{FindingPick{Type: "none"}, p.Check, "", ErrNoFinding},
		{pick, p.Check, strings.Repeat("x", MaxSilenceNote+1), ErrClosingNote},
	} {
		if _, err := e.CloseFindings(ctx, c.pick, c.check, c.note, false); !errors.Is(err, c.want) {
			t.Errorf("%+v: %v", c.pick, err)
		}
	}
	if got := totals(e); got != "9 2 2 3" {
		t.Fatalf("closed though it was refused: %s", got)
	}
	done, err := e.CloseFindings(ctx, pick, p.Check, " patched on\nMonday", false)
	if err != nil || done.Findings != 2 || !batchID.MatchString(done.Batch) {
		t.Fatalf("%+v %v", done, err)
	}
	if got := totals(e); got != "7 4 2 1" {
		t.Errorf("after: %s", got)
	}
	for _, c := range e.Closings() {
		if !c.Keep || c.Note != "patched on Monday" || c.Batch != done.Batch || c.Level != "critical" {
			t.Errorf("%+v", c)
		}
	}
	// All on a resource, some of it closed already; a threat isn't kept
	// closed when it is seen again.
	res := FindingPick{Table: "securityhub_findings", Resource: "i-1"}
	if p, err = e.PickFindings(ctx, res, false); err != nil || p.Findings != 2 || p.Threats != 1 {
		t.Fatalf("%v %s", err, pickText(p))
	}
	if _, err := e.CloseFindings(ctx, res, p.Check, "", false); err != nil {
		t.Fatal(err)
	}
	keep := map[string]bool{}
	for _, c := range e.Closings() {
		keep[c.ID] = c.Keep
	}
	if len(keep) != 4 || keep["brute"] || !keep["cve2"] {
		t.Errorf("%v", keep)
	}
	// What is closed, by the ones it was closed with; from another run, too.
	e = hubFixture(t, Options{ClosedPath: path}, nil)
	for _, b := range []string{done.Batch, "cve"} {
		p, err = e.PickFindings(ctx, FindingPick{Batch: b}, true)
		if err != nil || p.Findings != 2 || p.List[0].Note != "patched on Monday" || p.List[0].Closed == "" || p.List[0].Batch != done.Batch {
			t.Fatalf("%s: %v %+v", b, err, p)
		}
	}
	if p, err := e.PickFindings(ctx, FindingPick{Batch: "ffffffff"}, true); err != nil || p.Findings != 0 {
		t.Errorf("no such batch: %v %+v", err, p)
	}
	if _, err := e.ReopenFindings(ctx, FindingPick{Batch: "cve"}, "x"); !errors.Is(err, ErrPickChanged) {
		t.Errorf("reopened unseen: %v", err)
	}
	if _, err := e.ReopenFindings(ctx, FindingPick{Batch: "cve"}, p.Check); err != nil {
		t.Fatal(err)
	}
	if got := totals(e); got != "7 4 1 2" {
		t.Errorf("open again: %s", got)
	}
	// One that was closed by itself is alone.
	if _, err := e.CloseFinding(ctx, ClosingInput{ID: "cve"}); err != nil {
		t.Fatal(err)
	}
	if p, err := e.PickFindings(ctx, FindingPick{Batch: "cve"}, true); err != nil || p.Findings != 1 || p.List[0].ID != "cve" {
		t.Errorf("%v %+v", err, p)
	}
}

// GuardDuty's findings and Security Hub's copies of them are one each.
func TestCloseFindingsBoth(t *testing.T) {
	ctx := context.Background()
	e := guardFixture(t, Options{ClosedPath: filepath.Join(t.TempDir(), "c.json"), Alerts: []AlertRule{mustRule(t, "suspects/24h")}})
	pick := FindingPick{Levels: []string{"high"}, Kind: "threat"}
	p, err := e.PickFindings(ctx, pick, false)
	if err != nil || p.Findings != 4 || p.Serious != 4 {
		t.Fatalf("%v %s", err, pickText(p))
	}
	if got := panelOf(t, guardBoard(t, e, "alb_logs"), "suspects", "client_ip", "risk"); got != "10.1.1.1 30\n10.1.1.2 30" {
		t.Fatalf("suspects before:\n%s", got)
	}
	if _, err := e.CloseFindings(ctx, pick, p.Check, "", true); err != nil {
		t.Fatal(err)
	}
	if got := panelOf(t, guardBoard(t, e, "alb_logs"), "suspects", "client_ip", "risk"); got != "10.1.1.1 30" {
		t.Errorf("suspects:\n%s", got)
	}
	for _, c := range e.Closings() {
		if !c.Keep {
			t.Errorf("%+v", c)
		}
	}
	// An access key's finding is by whose it is.
	if p, err := e.PickFindings(ctx, FindingPick{Resource: "App/alice"}, true); err != nil || p.Findings != 1 || p.List[0].ID != "keys" {
		t.Errorf("%v %s", err, pickText(p))
	}
}

func TestRedactFindings(t *testing.T) {
	ctx := context.Background()
	e := guardFixture(t, Options{Redactor: redact.New([]byte(strings.Repeat("k", 32)))})
	p, err := e.PickFindings(ctx, FindingPick{Resource: "App/alice"}, false)
	if err != nil || p.Findings != 1 || p.List[0].Title == "" {
		t.Fatalf("%v %+v", err, p)
	}
	if err := e.RedactFindings(p); err != nil {
		t.Fatal(err)
	}
	if f := p.List[0]; !strings.HasPrefix(f.Resource, "App/session-") || !strings.HasPrefix(f.Account, "account-") || f.Title != "" || p.Check != "" || f.Type == "" {
		t.Errorf("%+v", p)
	}
	if err := guardFixture(t, Options{}).RedactFindings(p); !errors.Is(err, ErrNoRedact) {
		t.Error(err)
	}
}

// A command that closes findings with --encrypt-cache takes the ones closed
// before in plain text along; one that only reads leaves them.
func TestCloseFindingsPlainBefore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	was, now := filepath.Join(dir, "c.json"), filepath.Join(dir, "c.sealed")
	if _, err := guardFixture(t, Options{ClosedPath: was}).CloseFinding(ctx, ClosingInput{ID: "keys"}); err != nil {
		t.Fatal(err)
	}
	key, err := sealed.NewKey(strings.Repeat("k", 40), "events")
	if err != nil {
		t.Fatal(err)
	}
	isThere := func(p string) bool { _, err := os.Lstat(p); return err == nil }
	o := Options{ClosedPath: now, ClosedWere: was, EventsKey: key, LeavePlain: true}
	e := guardFixture(t, o)
	if l := e.Closings(); len(l) != 1 || !isThere(was) || isThere(now) {
		t.Fatalf("read: %+v", l)
	}
	pick := FindingPick{Batch: "keys"}
	p, err := e.PickFindings(ctx, pick, true)
	if err != nil || p.Findings != 1 {
		t.Fatalf("%v %+v", err, p)
	}
	if _, err := e.CloseFinding(ctx, ClosingInput{ID: "c2"}); err != nil {
		t.Fatal(err)
	}
	if isThere(was) || !isThere(now) {
		t.Error("the plain file is still there")
	}
	if _, err := e.ReopenFindings(ctx, pick, p.Check); err != nil {
		t.Fatal(err)
	}
	if l := guardFixture(t, o).Closings(); len(l) != 1 || l[0].ID != "c2" {
		t.Errorf("the next run: %+v", l)
	}
}

// Two local-athenas close findings of the same logs: neither loses what the
// other did, and each has it without starting again.
func TestClosingsShared(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "events", "c.json")
	ui, cmd := guardFixture(t, Options{ClosedPath: path}), guardFixture(t, Options{ClosedPath: path})
	if _, err := cmd.CloseFinding(ctx, ClosingInput{ID: "keys"}); err != nil {
		t.Fatal(err)
	}
	gen := ui.Status().Generation
	for stop := time.Now().Add(20 * time.Second); ui.Status().Generation == gen && time.Now().Before(stop); {
		time.Sleep(10 * time.Millisecond)
	}
	if l := ui.Closings(); len(l) != 1 || ui.Status().Generation == gen {
		t.Errorf("the web UI has %+v", l)
	}
	if got := panelOf(t, guardBoard(t, ui, "alb_logs"), "suspects", "client_ip", "risk"); got != "10.1.1.1 30" {
		t.Errorf("suspects:\n%s", got)
	}
	// At once.
	var wg sync.WaitGroup
	for i, id := range []string{"brute", "c2", "scan", "file"} {
		e := []*Engine{ui, cmd}[i%2]
		wg.Go(func() {
			if _, err := e.CloseFinding(ctx, ClosingInput{ID: id}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if err := cmd.ReopenFinding(ctx, "keys"); err != nil {
		t.Error(err)
	}
	for name, e := range map[string]*Engine{"web UI": ui, "command": cmd} {
		if d := panelOf(t, guardBoard(t, e, "guardduty_findings"), "totals", "findings", "closed"); d != "2 5" {
			t.Errorf("%s: %s", name, d)
		}
		if l := e.Closings(); len(l) != 4 {
			t.Errorf("%s: %+v", name, l)
		}
	}
}
