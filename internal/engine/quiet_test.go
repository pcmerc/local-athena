package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
)

// quietLogs are a load balancer's logs of first days before 15 December 2026
// up to that day, when 192.0.2.9 is there each day at noon; the others on
// the days before it that seen says.
func quietLogs(t *testing.T, first int, seen map[string][]int, o Options) *Engine {
	t.Helper()
	o.Source = t.TempDir()
	on := map[int][]string{}
	for who, days := range seen {
		for _, d := range days {
			on[d] = append(on[d], who)
		}
	}
	var lines []string
	for d := first; d >= 0; d-- {
		at := backAt(-24*d+12, 0)
		for i, who := range append([]string{"192.0.2.9"}, on[d]...) {
			lines = append(lines, actionLine(at.Add(time.Duration(i)*time.Second), "web", who, "10.0.0.5:80", "200", "forward"))
		}
	}
	writeGz(t, filepath.Join(o.Source, "123456789012_elasticloadbalancing_us-east-1_app.web.1_20261215T1200Z_10.0.0.1_a.log.gz"), lines...)
	o.BlockedPath = filepath.Join(t.TempDir(), "x.blocklist.json")
	return load(t, o)
}

// The digest tells of an address once, on the day it has been on the list
// for 30 days and nobody has seen it for as long.
func TestQuietDigest(t *testing.T) {
	ctx := context.Background()
	// .1 was last there 30 days and some hours before the day's end, .2 a
	// day less, .3 long ago, .4 never, .5 yesterday; the network's 8 with .1.
	e := quietLogs(t, 45, map[string][]int{"203.0.113.1": {40, 30}, "203.0.113.2": {29}, "203.0.113.3": {44}, "203.0.113.5": {35, 1}, "198.51.100.8": {30}},
		Options{Redactor: redact.New(bytes.Repeat([]byte{7}, 32))})
	day := func(back int) (*Digest, string) {
		t.Helper()
		d, err := e.Digest(ctx, backAt(-24*back, 0), backAt(-24*back+24, 0))
		if err != nil {
			t.Fatal(err)
		}
		return d, strings.Join(d.Quiet.lines(), "\n")
	}
	if d, _ := day(0); d.Quiet != nil {
		t.Errorf("nothing kept: %+v", d.Quiet)
	}
	const list = "203.0.113.1\n203.0.113.2\n203.0.113.3\n203.0.113.4\n203.0.113.5\n198.51.100.0/24"
	keep(t, e, BlockCheckRequest{List: list, From: "2026-10-31T12:00"})
	const end = ". To take them off the list: Check a block… on the page, or local-athena block --unblock"
	for back, want := range map[int]string{
		0:  "2 blocked addresses not seen for 30 days: 203.0.113.1 (last seen on 15 Nov); 198.51.100.0/24 (last seen on 15 Nov) (4 with those from before)" + end,
		1:  "", // nobody new
		14: "1 blocked address not seen for 30 days: 203.0.113.3 (last seen on 1 Nov) (2 with those from before)" + end,
	} {
		if d, got := day(back); got != want || (d.Quiet == nil) != (want == "") {
			t.Errorf("%d days before: %s\nwant %s", back, got, want)
		}
	}
	// It is in the digest's text and on its page once, and a redacted one
	// has labels.
	page, err := e.DigestPage(ctx, DigestRequest{Day: "2026-12-15"}, backAt(26, 0))
	if err != nil {
		t.Fatal(err)
	}
	if last := page.Sections[len(page.Sections)-1]; last.Title != "Blocked addresses" || len(last.Lines) != 1 || strings.Count(page.Text, "not seen for 30 days") != 1 {
		t.Errorf("on the page: %+v\n%s", last, page.Text)
	}
	red, err := e.RedactedDigest(ctx, backAt(0, 0), backAt(24, 0))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	if got := strings.Join(red.Lines(), "\n") + string(b); red.Quiet == nil || anyAddress.MatchString(got) || !strings.Contains(got, "30 days: client-") {
		t.Errorf("redacted:\n%s", got)
	}

	// From when it is on the list counts: none of these has been for 30 days.
	keep(t, e, BlockCheckRequest{List: list, From: "2026-11-20T12:00"})
	if d, got := day(0); d.Quiet != nil {
		t.Errorf("on the list since November 20: %s", got)
	}
	// One that was never there counts from then alone.
	keep(t, e, BlockCheckRequest{List: "203.0.113.4", From: "2026-11-15T12:00"})
	if _, got := day(0); got != "1 blocked address not seen for 30 days: 203.0.113.4 (not once since 15 Nov). To take it off the list: Check a block… on the page, or local-athena block --unblock" {
		t.Errorf("never seen: %s", got)
	}
	// What a firewall stops is in no load balancer's log.
	keep(t, e, BlockCheckRequest{List: `{"RuleGroup":{"RulesSource":{"StatelessRulesAndCustomActions":{"StatelessRules":[{"Source":"203.0.113.4/32"}]}}}}`})
	e.blocked.Addresses[0].since = backAt(-24*30+12, 0)
	if d, got := day(0); d.Quiet != nil {
		t.Errorf("a firewall's: %s", got)
	}
}

// Logs that don't go back far enough, or stopped, can't tell, and nothing is
// said of it. Out of time, that is.
func TestQuietCant(t *testing.T) {
	ctx := context.Background()
	e := quietLogs(t, 20, nil, Options{})
	keep(t, e, BlockCheckRequest{List: "203.0.113.4", From: "2026-11-26T12:00"})
	e.blocked.Addresses[0].since = backAt(-24*30+12, 0)
	d := &Digest{From: backAt(0, 0), To: backAt(24, 0), Tables: []DigestTable{{Table: "alb_logs", Requests: 1}}}
	if e.addQuiet(ctx, d); d.Quiet != nil {
		t.Errorf("20 days of logs: %+v", d.Quiet)
	}
	late, cancel := context.WithCancel(ctx)
	cancel()
	if e.addQuiet(late, d); d.Quiet == nil || strings.Join(d.Quiet.lines(), "") != "Couldn't look for blocked addresses that went quiet: it took too long" {
		t.Errorf("out of time: %+v", d.Quiet)
	}

	e = quietLogs(t, 45, nil, Options{})
	keep(t, e, BlockCheckRequest{List: "203.0.113.4", From: "2026-11-17T12:00"})
	for days, table := range map[int]string{
		2: "alb_logs", // the newest log is older than a day by then
		0: "waf_logs", // a digest of other logs
	} {
		d := &Digest{From: backAt(24*days, 0), To: backAt(24*days+24, 0), Tables: []DigestTable{{Table: table}}}
		e.blocked.Addresses[0].since = backAt(24*(days-30)+12, 0)
		if e.addQuiet(ctx, d); d.Quiet != nil {
			t.Errorf("%s, %d days on: %+v", table, days, d.Quiet)
		}
		if d.Tables[0].Table = "alb_logs"; days == 0 {
			if e.addQuiet(ctx, d); d.Quiet == nil || d.Quiet.Count != 1 {
				t.Errorf("the same of these logs: %+v", d.Quiet)
			}
		}
	}
}
