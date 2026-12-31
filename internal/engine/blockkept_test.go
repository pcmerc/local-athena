package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// keptLogs are a WAF's and a load balancer's logs of 15 December 2026, from
// 6:00 to 10:00. 203.0.113.1 is only counted, at 7:30 and at 9:30;
// 203.0.113.2 gets in until 9:10 and is stopped from then on; 203.0.113.3
// gets in at 7:30 only; two of 198.51.100.0/24 come to a load balancer with
// no web ACL at 9:40; and 192.0.2.9 is nobody's business.
func keptLogs(t *testing.T, o Options) *Engine {
	t.Helper()
	counted := `{"ruleId":"block-list","action":"COUNT"}`
	var waf, lb []string
	add := func(n, hour, min int, client, action, by, count string) {
		waf = append(waf, times(n, backAt(hour, min), func(at time.Time) string { return ruleLine(at, "shop", client, action, by, count, "") })...)
	}
	add(1, 6, 0, "192.0.2.9", "ALLOW", "Default_Action", "")
	add(4, 7, 30, "203.0.113.1", "ALLOW", "Default_Action", counted)
	add(2, 7, 30, "203.0.113.3", "ALLOW", "Default_Action", "")
	add(7, 9, 5, "203.0.113.2", "ALLOW", "Default_Action", "")
	add(6, 9, 11, "203.0.113.2", "BLOCK", "block-list", "")
	add(9, 9, 30, "203.0.113.1", "ALLOW", "Default_Action", counted)
	add(1, 10, 0, "192.0.2.9", "ALLOW", "Default_Action", "")
	for _, at := range []time.Time{backAt(6, 0), backAt(10, 0)} {
		lb = append(lb, actionLine(at, "web", "192.0.2.9", "10.0.0.5:80", "200", "waf,forward"))
	}
	for i := range 3 {
		lb = append(lb, actionLine(backAt(9, 30).Add(time.Duration(i)*time.Second), "web", "203.0.113.1", "10.0.0.5:80", "200", "waf,forward"))
		lb = append(lb, actionLine(backAt(9, 40).Add(time.Duration(i)*time.Second), "old", fmt.Sprintf("198.51.100.%d", 7+i%2), "10.0.0.5:80", "200", "forward"))
	}
	slices.SortFunc(lb, func(a, b string) int { return strings.Compare(a[6:33], b[6:33]) })
	o.Source = t.TempDir()
	writeGz(t, filepath.Join(o.Source, "AWSLogs/123456789012/WAFLogs/us-east-1/shop/2026/12/15/09/00/123456789012_waflogs_us-east-1_shop_20261215T0900Z_a.log.gz"), waf...)
	writeGz(t, filepath.Join(o.Source, "AWSLogs/123456789012/elasticloadbalancing/us-east-1/2026/12/15/123456789012_elasticloadbalancing_us-east-1_app.web.1_20261215T1000Z_10.0.0.1_a.log.gz"), lb...)
	if o.BlockedPath == "" {
		o.BlockedPath = filepath.Join(t.TempDir(), "x.blocklist.json")
	}
	return load(t, o)
}

const keptList4 = "203.0.113.1\n203.0.113.2\n203.0.113.3\n198.51.100.0/24\n192.0.2.77"

func keep(t *testing.T, e *Engine, req BlockCheckRequest) *BlockKept {
	t.Helper()
	k, err := e.KeepBlocklist(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestBlocklistAlert(t *testing.T) {
	ctx := context.Background()
	e := keptLogs(t, Options{Alerts: signRules(t, "blocklist")})
	if k, err := e.KeptBlocklist(); k != nil || err != nil {
		t.Errorf("nothing kept: %+v, %v", k, err)
	}
	for _, a := range e.Alerts() {
		if a.Error != "" || a.Firing || !strings.Contains(a.Detail, "no block list is kept") {
			t.Errorf("nothing kept: %+v", a)
		}
	}

	k := keep(t, e, BlockCheckRequest{List: keptList4, From: "2026-12-15T07:00"})
	if k.Addresses != 5 || k.Since != "2026-12-15T07:00:00Z" || k.File || !k.Watched || k.Kind != "" {
		t.Errorf("%+v", k)
	}
	// In the newest hour, up to 10:00. .2 is stopped by then, .3 was let in
	// before. What the load balancer has of .1 the WAF's log explains, and it
	// is told of once.
	got := messages(e.checkAlerts(ctx, backAt(11, 0)))
	const want = "Alert blocklist: 2 new blocked addresses that still get in: 203.0.113.1 (3 requests let in: AWS WAF let it in, at `app/web/1`), " +
		"198.51.100.0/24 (2 of its addresses, 3 requests let in: no web ACL is in front of this load balancer, at `app/old/1`), in the newest 1 h of logs in alb_logs"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got := messages(e.checkAlerts(ctx, backAt(11, 1))); strings.Contains(got, "Alert ") {
		t.Errorf("told of again: %s", got)
	}

	// A list that is newer than the logs says so, and one that is gone.
	keep(t, e, BlockCheckRequest{List: keptList4, From: "2026-12-15T12:00", To: "2026-12-16T00:00"})
	e.checkAlerts(ctx, backAt(11, 2))
	for _, a := range e.Alerts() {
		if a.Error != "" || a.Detail != "the block list is newer than these logs" {
			t.Errorf("a newer list: %+v", a)
		}
	}
	// With no time asked for it counts from now on.
	if k := keep(t, e, BlockCheckRequest{List: "203.0.113.1"}); k.Since != k.Kept {
		t.Errorf("from now on: %+v", k)
	}
	if err := e.ForgetBlocklist(); err != nil {
		t.Fatal(err)
	}
	if k, err := e.KeptBlocklist(); k != nil || err != nil || stampOf(e.opts.BlockedPath) != nil {
		t.Errorf("forgotten: %+v, %v", k, err)
	}
}

// What is told is what was let in since the block should have worked, of
// each address by its own time.
func TestBlockedIn(t *testing.T) {
	ctx := context.Background()
	e := keptLogs(t, Options{})
	tables := e.tablesNow()
	texts := func(from, to time.Time) string {
		t.Helper()
		list, err := e.blockedIn(ctx, tables, from, to)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, it := range list {
			out = append(out, it.text)
		}
		return strings.Join(out, "\n")
	}
	keep(t, e, BlockCheckRequest{List: keptList4, Last: -1})
	const net = "198.51.100.0/24 (2 of its addresses, 3 requests let in: no web ACL is in front of this load balancer, at `app/old/1`)"
	if got, want := texts(backAt(0, 0), backAt(24, 0)), "203.0.113.1 (13 requests let in: only counted by block-list, at `shop`)\n"+net+"\n203.0.113.3 (2 requests let in: no rule stopped or counted it, at `shop`)"; got != want {
		t.Errorf("all day:\n%s\nwant\n%s", got, want)
	}
	if got := texts(backAt(9, 0), backAt(9, 10)); got != "203.0.113.2 (7 requests let in: no rule stopped or counted it, at `shop`)" {
		t.Errorf("before it was stopped: %s", got)
	}
	keep(t, e, BlockCheckRequest{List: keptList4, From: "2026-12-15T08:00"})
	if got, want := texts(backAt(0, 0), backAt(24, 0)), "203.0.113.1 (9 requests let in: only counted by block-list, at `shop`)\n"+net; got != want {
		t.Errorf("since 8:00:\n%s\nwant\n%s", got, want)
	}

	// Very many times are told apart in few queries, none too early.
	l := &keptList{}
	for i := range 100 {
		l.Addresses = append(l.Addresses, keptAddress{since: backAt(8, 0).Add(time.Duration(i) * time.Second)})
	}
	at, of := l.blockTimes(backAt(8, 0), backAt(9, 0))
	n := 0
	for i := range at {
		for _, a := range of[i] {
			n++
			if at[i].Before(l.Addresses[a].since) {
				t.Errorf("%d counts from %s, before %s", a, at[i], l.Addresses[a].since)
			}
		}
	}
	if len(at) != maxBlockSince || n != 100 {
		t.Errorf("%d times, %d entries", len(at), n)
	}

	// The list that is kept is checked without giving it again.
	if b := checkOf(t, e, BlockCheckRequest{Kept: true, Last: -1}); len(b.Addresses) != 5 || b.Through != 3 {
		t.Errorf("%s", checked(b))
	}
}

func TestBlocklistReplay(t *testing.T) {
	e := keptLogs(t, Options{})
	if b := backtest(t, e, BacktestOptions{Table: "waf_logs"}, "blocklist")["blocklist"]; !strings.Contains(b.Error, "no block list is kept") {
		t.Errorf("nothing kept: %+v", b)
	}
	keep(t, e, BlockCheckRequest{List: keptList4, Last: -1})
	b := backtest(t, e, BacktestOptions{Table: "waf_logs"}, "blocklist")["blocklist"]
	if b.Error != "" || b.Fired != 1 || b.Checks != 5 || !strings.HasPrefix(b.Episodes[0].Start, "2026-12-15T08:00:00") || !strings.Contains(b.Episodes[0].Value, "203.0.113.1 (4 requests let in") {
		t.Errorf("%+v", b)
	}
}

func TestBlocklistDigest(t *testing.T) {
	ctx := context.Background()
	e := keptLogs(t, Options{Redactor: redact.New(bytes.Repeat([]byte{7}, 32))})
	day := func() (*Digest, string) {
		t.Helper()
		d, err := e.Digest(ctx, backAt(0, 0), backAt(24, 0))
		if err != nil {
			t.Fatal(err)
		}
		return d, strings.Join(d.Lines(), "\n")
	}
	if d, text := day(); d.GotIn != nil || strings.Contains(text, "still get") {
		t.Errorf("nothing kept:\n%s", text)
	}
	keep(t, e, BlockCheckRequest{List: keptList4, From: "2026-12-15T08:00"})
	const line = "\n2 blocked addresses that still get in: 203.0.113.1 (9 requests let in: only counted by block-list, at `shop`); 198.51.100.0/24 (2 of its addresses"
	if d, text := day(); d.GotIn == nil || !strings.Contains(text, line) || strings.Count(text, "still get in") != 1 {
		t.Errorf("no %q in\n%s", line, text)
	}
	page, err := e.DigestPage(ctx, DigestRequest{Day: "2026-12-15"}, backAt(26, 0))
	if err != nil {
		t.Fatal(err)
	}
	if last := page.Sections[len(page.Sections)-1]; last.Title != "Blocked addresses" || len(last.Lines) != 1 {
		t.Errorf("on the page: %+v", last)
	}
	red, err := e.RedactedDigest(ctx, backAt(0, 0), backAt(24, 0))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	if got := strings.Join(red.Lines(), "\n") + string(b); red.GotIn == nil || anyAddress.MatchString(got) || !strings.Contains(got, "2 blocked addresses that still get in: client-") {
		t.Errorf("redacted:\n%s", got)
	}
}

// A file that --blocklist names is read again when it changes, and each
// address counts from when the file first had it.
func TestBlocklistFile(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "list.json")
	write := func(at time.Time, text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
	}
	set := func(addrs ...string) string {
		b, _ := json.Marshal(map[string]any{"IPSet": map[string]any{"Name": "x", "Addresses": addrs}, "LockToken": "a"})
		return string(b)
	}
	write(backAt(7, 0), set("203.0.113.1/32"))
	store := filepath.Join(t.TempDir(), "x.blocklist.json")
	e := keptLogs(t, Options{Blocklist: file, BlockedPath: store, Alerts: signRules(t, "blocklist/3h")})
	since := func() string {
		t.Helper()
		e.refreshBlocked(backAt(12, 0))
		var out []string
		for _, a := range e.blockedNow().Addresses {
			out = append(out, a.Address+" "+a.since.Format("15:04"))
		}
		return strings.Join(out, ", ")
	}
	if got := since(); got != "203.0.113.1/32 07:10" {
		t.Errorf("from the file: %s", got)
	}
	firing := 0
	for _, a := range e.Alerts() {
		firing += b2i(a.Firing)
	}
	if firing == 0 {
		t.Errorf("%+v", e.Alerts())
	}
	write(backAt(9, 0), set("203.0.113.3/32", "203.0.113.1/32"))
	if got := since(); got != "203.0.113.3/32 09:10, 203.0.113.1/32 07:10" {
		t.Errorf("one more: %s", got)
	}
	// Half of it, while it is written: the list stays, and it is told of only
	// when it stays so.
	write(backAt(10, 0), `{"IPSet":{"Addr`)
	for _, c := range []struct {
		at  time.Time
		bad bool
	}{{backAt(12, 1), false}, {backAt(12, 2), false}, {backAt(12, 4), true}} {
		e.refreshBlocked(c.at)
		if err := e.blockedProblem(); (err != nil) != c.bad || len(e.blockedNow().Addresses) != 2 || err != nil && strings.Contains(err.Error(), file) {
			t.Errorf("at %s: %v", c.at, err)
		}
	}
	write(backAt(11, 0), set("203.0.113.1/32"))
	if got := since(); got != "203.0.113.1/32 07:10" || e.blockedProblem() != nil {
		t.Errorf("whole again: %s, %v", got, e.blockedProblem())
	}
	// It is the file's: the page can't change it.
	if _, err := e.KeepBlocklist(ctx, BlockCheckRequest{List: "203.0.113.9"}); !errors.Is(err, ErrBlockedFromFile) {
		t.Errorf("kept over the file's: %v", err)
	}
	if err := e.ForgetBlocklist(); !errors.Is(err, ErrBlockedFromFile) {
		t.Errorf("forgot the file's: %v", err)
	}
	if k, err := e.KeptBlocklist(); err != nil || !k.File || k.Kind != "waf" || k.Since != "2026-12-15T07:10:00Z" {
		t.Errorf("%+v, %v", k, err)
	}
	// The next run knows since when, whatever the file's time is now.
	write(backAt(11, 30), set("203.0.113.1/32", "203.0.113.2/32"))
	e = keptLogs(t, Options{Blocklist: file, BlockedPath: store})
	if got := since(); got != "203.0.113.1/32 07:10, 203.0.113.2/32 11:40" {
		t.Errorf("the next run: %s", got)
	}
	// A file that isn't one keeps it from starting.
	write(backAt(11, 0), "nobody")
	if _, err := Open(Options{Source: t.TempDir(), Blocklist: file, BlockedPath: store}); !errors.Is(err, errNoList) {
		t.Errorf("a file with no list: %v", err)
	}
}

func TestBlocklistRule(t *testing.T) {
	for _, s := range []string{"/checkout blocklist", "group=app/web/1 blocklist", "waf blocklist", "blocklist>2", "blocklist/25h"} {
		if _, err := ParseAlertRule(s); err == nil {
			t.Errorf("%q is a rule", s)
		}
	}
	path := filepath.Join(t.TempDir(), "x.json")
	for _, c := range []struct {
		o    Options
		want error
	}{
		{Options{}, errBlockedNoKeep},
		{Options{BlockedPath: path, BlockedSealed: true}, errBlockedSealed},
		{Options{BlockedPath: path, Hide: hideFile(t, nil, "addresses"), HideKey: hideKeyFor("k")}, errBlockedHidden},
	} {
		c.o.Source, c.o.Alerts = t.TempDir(), signRules(t, "blocklist")
		if _, err := Open(c.o); !errors.Is(err, c.want) {
			t.Errorf("%v, want %v", err, c.want)
		}
	}
	// With no list, security says nothing of it; with one it watches the logs
	// that tell.
	e := keptLogs(t, Options{Alerts: signRules(t, "security")})
	on := func() (out []string) {
		e.checkAlerts(context.Background(), backAt(11, 0))
		for _, a := range e.Alerts() {
			if a.Rule == "blocklist" {
				out = append(out, a.Table)
			}
		}
		slices.Sort(out)
		return out
	}
	if got := on(); len(got) != 0 {
		t.Errorf("with no list: %v", got)
	}
	keep(t, e, BlockCheckRequest{List: keptList4, Last: -1})
	if got := on(); !slices.Equal(got, []string{"alb_logs", "waf_logs"}) {
		t.Errorf("with a list: %v", got)
	}
}

// A run with a key takes the list over from one without, and the plain file
// goes; what was kept later wins.
func TestBlocklistSealed(t *testing.T) {
	dir := t.TempDir()
	plain, enc := filepath.Join(dir, "x.blocklist.json"), filepath.Join(dir, "x.blocklist.sealed")
	keep(t, keptLogs(t, Options{BlockedPath: plain}), BlockCheckRequest{List: keptList4, Last: -1})
	key, err := sealed.NewKey(strings.Repeat("k", 44), "events")
	if err != nil {
		t.Fatal(err)
	}
	o := Options{BlockedPath: enc, BlockedWere: plain, EventsKey: key}
	e := keptLogs(t, o)
	if got := e.TakenOver(); got.Blocked != 5 || got.Problem != "" || stampOf(plain) != nil {
		t.Errorf("%+v", got)
	}
	b, err := os.ReadFile(enc)
	if err != nil || !sealed.IsSealed(b) || bytes.Contains(b, []byte("203.0.113")) {
		t.Errorf("not encrypted: %v", err)
	}
	if k, err := e.KeptBlocklist(); err != nil || k == nil || k.Addresses != 5 {
		t.Errorf("%+v, %v", k, err)
	}
	// Another run's change is seen, and a file that isn't ours is told of.
	keep(t, keptLogs(t, Options{BlockedPath: enc, EventsKey: key}), BlockCheckRequest{List: "203.0.113.1", Last: -1})
	if k, err := e.KeptBlocklist(); err != nil || k.Addresses != 1 {
		t.Errorf("%+v, %v", k, err)
	}
	if err := os.WriteFile(enc, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := e.KeptBlocklist(); err == nil || k != nil || strings.Contains(err.Error(), dir) {
		t.Errorf("a broken file: %+v, %v", k, err)
	}
	// Only whoever changes it is told where it is.
	if err := e.ForgetBlocklist(); err == nil || !strings.Contains(err.Error(), "delete "+enc) {
		t.Errorf("forgetting a broken one: %v", err)
	}
}
