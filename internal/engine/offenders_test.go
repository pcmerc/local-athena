package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const nuclei = "Mozilla/5.0 (compatible; Nuclei - Open-source project)"

// offenderDays: a log file for each of the days up to 10 December, with
// ordinary clients on all of them; who (day of the month: clients) scanned.
func offenderDays(t *testing.T, days int, who map[int][]string) string {
	t.Helper()
	dir := t.TempDir()
	for d := range days {
		day := time.Date(2026, 12, 10-d, 10, 0, 0, 0, time.UTC)
		var lines []string
		for i := range 30 {
			lines = append(lines, sizedLine(day.Add(time.Duration(i)*time.Minute), fmt.Sprintf("198.51.100.%d", 1+i%10), browser, "10.0.0.1:80", "/api/items", 200, 100))
		}
		for _, c := range who[day.Day()] {
			lines = append(lines, sizedLine(day.Add(31*time.Minute), c, nuclei, "10.0.0.1:80", "/health", 200, 100))
		}
		writeGz(t, filepath.Join(dir, fmt.Sprintf("%02d.log.gz", day.Day())), lines...)
	}
	return dir
}

// recordRows is the record, as text.
func recordRows(t *testing.T, e *Engine) string {
	t.Helper()
	return rowsText(t, query(t, e, "SELECT strftime(day, '%d') AS d, client, risk, kinds, requests FROM "+recordTable+" ORDER BY ALL"), "d", "client", "risk", "kinds", "requests")
}

func TestOffenders(t *testing.T) {
	ctx := context.Background()
	dir := offenderDays(t, 6, map[int][]string{10: {"203.0.113.1", "203.0.113.2"}, 9: {"203.0.113.1"}, 7: {"203.0.113.1", "203.0.113.3"}, 6: {"203.0.113.3"}})
	e := load(t, Options{Source: dir})
	// Back on the 10th after two earlier days: more risk, and listed. .3
	// was flagged on two days but isn't there now.
	want := "203.0.113.1 | 40 | 3 | nuclei user agent\n203.0.113.2 | 30 | <nil> | nuclei user agent"
	if got := rowsText(t, panel(t, e, takingHour, "suspects"), "client_ip", "risk", "days", "why"); got != want {
		t.Errorf("suspects:\n%s\nwant\n%s", got, want)
	}
	cols := []string{"client_ip", "days", "highest risk", "what", "first_day", "last_day", "requests"}
	want = "203.0.113.1 | 3 | 30 | scanning tool | 2026-12-07 | 2026-12-10 | 1"
	if got := rowsText(t, panel(t, e, takingHour, "offenders"), cols...); got != want {
		t.Errorf("offenders:\n%s\nwant\n%s", got, want)
	}
	want = "06 | 203.0.113.3 | 30 | scanning tool | 1\n07 | 203.0.113.1 | 30 | scanning tool | 1\n07 | 203.0.113.3 | 30 | scanning tool | 1\n" +
		"09 | 203.0.113.1 | 30 | scanning tool | 1\n10 | 203.0.113.1 | 30 | scanning tool | 1\n10 | 203.0.113.2 | 30 | scanning tool | 1"
	if got := recordRows(t, e); got != want {
		t.Errorf("record:\n%s\nwant\n%s", got, want)
	}
	// An earlier range looks at the days up to its own.
	then := takingHour
	then.From, then.To = "2026-12-07T10:00:00Z", "2026-12-07T11:00:00Z"
	want = "203.0.113.3 | 35 | 2\n203.0.113.1 | 30 | <nil>"
	if got := rowsText(t, panel(t, e, then, "suspects"), "client_ip", "risk", "days"); got != want {
		t.Errorf("on the 7th:\n%s\nwant\n%s", got, want)
	}

	// The alert: only the one that is back, once.
	e.opts.Alerts = signRules(t, "repeat")
	at := time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
	cs := e.checkAlerts(ctx, at)
	msg := "Alert repeat: 1 new client flagged on earlier days that is back: 203.0.113.1 (nuclei user agent, flagged on 3 of the last 30 days), in the newest 1 h of logs in alb_logs"
	if len(cs) != 1 || cs[0].Message != msg {
		t.Errorf("alert: %+v\nwant %s", cs, msg)
	}
	b := backtest(t, e, BacktestOptions{}, "repeat")["repeat"]
	if b.Error != "" || b.Fired != 1 || !strings.HasPrefix(b.Episodes[0].Start, "2026-12-10T11:") {
		t.Errorf("replayed: %+v", b)
	}

	// A finished day isn't read again; one with new logs is, once it was
	// read a while ago, and one whose logs went is forgotten.
	mark := func(ago string) {
		if err := e.exec(ctx, "UPDATE "+recordTable+" SET requests = 77", "UPDATE "+recordDaysTable+" SET read_at = read_at - INTERVAL '"+ago+"'"); err != nil {
			t.Fatal(err)
		}
	}
	mark("5 minutes")
	writeGz(t, filepath.Join(dir, "09b.log.gz"), sizedLine(time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC), "203.0.113.2", nuclei, "10.0.0.1:80", "/", 200, 1))
	if err := os.Remove(filepath.Join(dir, "06.log.gz")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	panel(t, e, takingHour, "offenders")
	if got := recordRows(t, e); strings.Contains(got, "06 |") || strings.Contains(got, "| 1") || !strings.Contains(got, "09 | 203.0.113.1 | 30 | scanning tool | 77") {
		t.Errorf("minutes later:\n%s", got)
	}
	mark("15 minutes")
	panel(t, e, takingHour, "offenders")
	want = "07 | 203.0.113.1 | 30 | scanning tool | 77\n07 | 203.0.113.3 | 30 | scanning tool | 77\n09 | 203.0.113.1 | 30 | scanning tool | 1\n09 | 203.0.113.2 | 30 | scanning tool | 1\n" +
		"10 | 203.0.113.1 | 30 | scanning tool | 77\n10 | 203.0.113.2 | 30 | scanning tool | 77"
	if got := recordRows(t, e); got != want {
		t.Errorf("later:\n%s\nwant\n%s", got, want)
	}
}

// The allowlist: a client on it whole is left out where the record is
// read, so taking it off brings its days back; an entry for some requests
// decides what is recorded.
func TestOffendersAllowlist(t *testing.T) {
	dir := offenderDays(t, 3, map[int][]string{10: {"203.0.113.1", "203.0.113.2"}, 9: {"203.0.113.1", "203.0.113.2"}, 8: {"203.0.113.1"}})
	f := allowOpen(t, "203.0.113.1")
	e := load(t, Options{Source: dir, Allowlist: f})
	if got := rowsText(t, panel(t, e, takingHour, "offenders"), "client_ip", "days"); got != "203.0.113.2 | 2" {
		t.Errorf("with one on the allowlist: %s", got)
	}
	if got := recordRows(t, e); !strings.Contains(got, "08 | 203.0.113.1") {
		t.Errorf("record: %s", got)
	}
	show := takingHour
	show.ShowKnown = true
	if got := rowsText(t, panel(t, e, show, "offenders"), "client_ip", "days"); got != "203.0.113.1 | 3\n203.0.113.2 | 2" {
		t.Errorf("shown: %s", got)
	}
	e = load(t, Options{Source: dir, Allowlist: allowOpen(t, "path:/health")})
	if got := recordRows(t, e); got != "" || len(panel(t, e, takingHour, "offenders").Rows) != 0 {
		t.Errorf("with their path on the allowlist: %s", recordRows(t, e))
	}
	if got := recordRows(t, e); got != "" {
		t.Errorf("record: %s", got)
	}
}

// What is recorded goes with the logs, and isn't there with --lazy.
func TestOffendersGone(t *testing.T) {
	ctx := context.Background()
	who := map[int][]string{10: {"203.0.113.1"}, 9: {"203.0.113.1"}, 7: {"203.0.113.1"}}
	dir := offenderDays(t, 6, who)
	db := filepath.Join(t.TempDir(), "c.duckdb")
	e := open(t, Options{Source: dir, DBPath: db})
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	panel(t, e, takingHour, "offenders")
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	// The next run has it already, and --keep takes the days it takes.
	e = open(t, Options{Source: dir, DBPath: db, Keep: 48 * time.Hour})
	if got := recordRows(t, e); !strings.Contains(got, "07 |") {
		t.Errorf("kept: %s", got)
	}
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := recordRows(t, e); got != "09 | 203.0.113.1 | 30 | scanning tool | 1\n10 | 203.0.113.1 | 30 | scanning tool | 1" {
		t.Errorf("with --keep: %s", got)
	}
	e.Close()
	e = open(t, Options{Source: dir, DBPath: db, Rebuild: true})
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := recordRows(t, e); got != "" {
		t.Errorf("rebuilt: %s", got)
	}
	e.Close()

	e = load(t, Options{Source: dir, Lazy: true})
	d, err := e.Dashboard(ctx, takingHour)
	if err != nil {
		t.Fatal(err)
	}
	if d.Panels["offenders"] != nil || rowsText(t, d.Panels["suspects"].Result, "client_ip", "risk") != "203.0.113.1 | 30" {
		t.Errorf("--lazy: %v", d.Panels["suspects"].Result.Rows)
	}
	if _, err := Open(Options{Source: dir, Lazy: true, Alerts: signRules(t, "repeat")}); err == nil || !strings.Contains(err.Error(), "--lazy") {
		t.Errorf("a repeat rule with --lazy: %v", err)
	}
}

// Hidden after it was recorded: the record goes, and what is being read
// then isn't written after.
func TestOffendersHidden(t *testing.T) {
	ctx := context.Background()
	dir := offenderDays(t, 3, map[int][]string{10: {"203.0.113.1"}, 9: {"203.0.113.1"}, 8: {"203.0.113.1"}})
	e := load(t, Options{Source: dir, Hide: hideFile(t, nil, "addresses all"), HideKey: hideKeyFor("k")})
	r := panel(t, e, takingHour, "offenders")
	if len(r.Rows) != 1 || col(t, r, 0, "days") != "3" || strings.Contains(recordRows(t, e), "203.0.113.1") {
		t.Errorf("hidden: %v\n%s", r.Rows, recordRows(t, e))
	}
	e.record.write.Lock()
	epoch := e.record.epoch
	e.record.write.Unlock()
	if err := e.dropRecord(ctx, "alb_logs"); err != nil {
		t.Fatal(err)
	}
	if ok, err := e.writeRecord(ctx, "alb_logs", time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC), 5, "s", epoch, []recorded{{client: "203.0.113.1", risk: 30}}); ok || err != nil {
		t.Errorf("written after the drop: %v %v", ok, err)
	}
	if got := recordRows(t, e); got != "" {
		t.Errorf("after the drop: %s", got)
	}
}

// In the background, a caller waits no longer than it says.
func TestOffendersBackground(t *testing.T) {
	ctx := context.Background()
	dir := offenderDays(t, 4, map[int][]string{10: {"203.0.113.1"}, 9: {"203.0.113.1"}, 8: {"203.0.113.1"}})
	e := load(t, Options{Source: dir, Background: true})
	tb, to := e.tablesNow()[0], time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
	e.record.mu.Lock() // someone else is at it
	err := e.useRecord(ctx, tb, recordFrom(to), to, time.Millisecond)
	var busy errReading
	if !errors.As(err, &busy) {
		t.Fatalf("while it is read: %v", err)
	}
	e.record.mu.Unlock()
	if err := e.useRecord(ctx, tb, recordFrom(to), to, time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := rowsText(t, panel(t, e, takingHour, "suspects"), "client_ip", "days"); got != "203.0.113.1 | 3" {
		t.Errorf("read: %s", got)
	}
	e.record.wg.Wait()
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.useRecord(ctx, tb, to.AddDate(0, 0, -3), to, time.Second); err == nil {
		t.Error("read after Close")
	}
}
