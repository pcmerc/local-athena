package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

func TestParseMaintenance(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip("no time zone data:", err)
	}
	utc := func(s string) time.Time {
		x, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	// 2026-12-20 is a Sunday.
	for _, c := range []struct {
		window, at string
		on         bool
		end        string // when on
	}{
		{"Sun 02:00-04:00", "2026-12-20 02:00", true, "2026-12-20 04:00"},
		{"Sun 02:00-04:00", "2026-12-20 03:59", true, "2026-12-20 04:00"},
		{"Sun 02:00-04:00", "2026-12-20 04:00", false, ""},
		{"Sun 02:00-04:00", "2026-12-21 03:00", false, ""}, // a Monday
		{"sunday 02:00-04:00", "2026-12-20 03:00", true, "2026-12-20 04:00"},
		{"Mon-Fri 22:00-06:00", "2026-12-21 23:00", true, "2026-12-22 06:00"}, // Mon night
		{"Mon-Fri 22:00-06:00", "2026-12-26 05:00", true, "2026-12-26 06:00"}, // Fri night, into Sat
		{"Mon-Fri 22:00-06:00", "2026-12-21 05:00", false, ""},                // Sun night isn't in it
		{"Mon-Fri 22:00-06:00", "2026-12-26 23:00", false, ""},                // Sat night
		{"Fri-Mon 12:00-13:00", "2026-12-20 12:30", true, "2026-12-20 13:00"}, // wraps through the weekend
		{"Fri-Mon 12:00-13:00", "2026-12-22 12:30", false, ""},                // Tue
		{"daily 23:30-24:00", "2026-12-22 23:45", true, "2026-12-23 00:00"},
		{"weekends 00:00-24:00", "2026-12-19 10:00", true, "2026-12-20 00:00"},
		{"weekdays 09:00-10:00", "2026-12-19 09:30", false, ""},
		{"2026-12-24 18:00-02:00", "2026-12-25 01:00", true, "2026-12-25 02:00"},
		{"2026-12-24 18:00-02:00", "2026-12-31 19:00", false, ""},
		// 02:00-04:00 in Berlin is 01:00-03:00 UTC in winter.
		{"Sun 02:00-04:00 Europe/Berlin", "2026-12-20 01:30", true, "2026-12-20 03:00"},
		{"Sun 02:00-04:00 Europe/Berlin", "2026-12-20 03:30", false, ""},
	} {
		m, err := ParseMaintenance(c.window)
		if err != nil {
			t.Errorf("%s: %v", c.window, err)
			continue
		}
		end, on := m.At(utc(c.at))
		if on != c.on || (on && !end.Equal(utc(c.end))) {
			t.Errorf("%s at %s: %v until %s, want %v until %s", c.window, c.at, on, end.UTC().Format("2006-01-02 15:04"), c.on, c.end)
		}
	}
	m, _ := ParseMaintenance("Sun 02:00-04:00 Europe/Berlin")
	if s, e, ok := m.Next(utc("2026-12-20 03:00")); !ok || !s.Equal(time.Date(2026, 12, 27, 2, 0, 0, 0, berlin)) || e.Sub(s) != 2*time.Hour {
		t.Errorf("next: %s %s %v", s, e, ok)
	}
	once, _ := ParseMaintenance("2026-12-24 18:00-24:00")
	if _, _, ok := once.Next(utc("2026-12-25 00:00")); ok {
		t.Error("a one-off window that is over has a next")
	}
	if s, _, ok := once.Next(utc("2026-12-20 00:00")); !ok || !s.Equal(utc("2026-12-24 18:00")) {
		t.Errorf("one-off next: %s %v", s, ok)
	}
	for _, bad := range []string{"", "Sun", "Sun 02:00", "Sun 2-4", "Sun 02:00-02:00", "Sun 25:00-26:00", "Sun 24:00-01:00",
		"Sun 02:00-04:60", "Sunny 02:00-04:00", "Mo 02:00-04:00", "2026-13-01 02:00-04:00", "Sun 02:00-04:00 Mars/Olympus",
		"Sun 02:00-04:00 ../../etc/passwd", "Sun 02:00-04:00 UTC extra"} {
		if _, err := ParseMaintenance(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

// A silenced alert is shown and kept but not sent; still firing when its
// silence ends, it is sent then; one whose start was sent has its end sent.
func TestSilencedAlerts(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	r, _ := ParseAlertRule("stale>20m")
	var told []AlertChange
	e := open(t, Options{Source: dir, Alerts: []AlertRule{r},
		OnAlert: func(c AlertChange) { told = append(told, c) }})
	logAt := func(name string, when time.Time) {
		alerts := e.opts.Alerts
		e.opts.Alerts = nil // Load checks them against the wall clock
		writeGz(t, filepath.Join(dir, name), albLine(when, 200, "10.0.0.1:80", "/", 0.01))
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		e.opts.Alerts = alerts
	}
	m := func(min int) time.Time { return at.Add(time.Duration(min) * time.Minute) }
	silence := func(from, to int, rule string) {
		e.alertMu.Lock()
		e.silences = []Silence{{ID: "s1", Rule: rule, start: m(from), until: m(to), Note: "deploying", By: "ana"}}
		e.alertMu.Unlock()
	}
	check := func(now time.Time) []AlertChange {
		t.Helper()
		told = nil
		return e.checkAlerts(ctx, now)
	}
	sent := func() (n int) {
		for _, c := range told {
			if c.Silenced == "" {
				n++
			}
		}
		return n
	}

	// 1. It starts while silenced, and the silence ends first.
	logAt("a.log.gz", at)
	silence(0, 30, "stale>20m")
	c := check(m(21))
	if len(c) != 1 || !c[0].Firing || c[0].Silenced != "silenced until 10 Dec 10:30 UTC by ana: deploying" || sent() != 0 {
		t.Fatalf("start while silenced: %+v", c)
	}
	if h := e.AlertHistory(); len(h) != 1 || h[0].Silenced == "" {
		t.Fatalf("history: %+v", h)
	}
	if c := check(m(25)); len(c) != 0 {
		t.Fatalf("still silenced: %+v", c)
	}
	c = check(m(31))
	if len(c) != 1 || !c[0].Firing || c[0].Silenced != "" || sent() != 1 ||
		c[0].Message != "Alert stale>20m: still firing now that its silence is over: no new logs for 31 min (newest log entry at 2026-12-10 10:00:00 UTC) in alb_logs" {
		t.Fatalf("silence over: %+v", c)
	}
	if h := e.AlertHistory(); h[0].Silenced != "" {
		t.Fatalf("sent, but the history says silenced: %+v", h)
	}
	if c := check(m(32)); len(c) != 0 {
		t.Fatalf("sent twice: %+v", c)
	}
	logAt("b.log.gz", m(40))
	if c := check(m(41)); len(c) != 1 || c[0].Firing || sent() != 1 {
		t.Fatalf("resolve: %+v", c)
	}

	// 2. Sent, then silenced: its end is sent all the same.
	silence(0, 0, "")
	if c := check(m(61)); len(c) != 1 || !c[0].Firing || sent() != 1 {
		t.Fatalf("second start: %+v", c)
	}
	silence(61, 120, "")
	logAt("c.log.gz", m(65))
	if c := check(m(66)); len(c) != 1 || c[0].Firing || c[0].Silenced != "" || sent() != 1 {
		t.Fatalf("resolve during a silence of a sent alert: %+v", c)
	}

	// 3. Started and ended inside the silence: neither is sent.
	if c := check(m(86)); len(c) != 1 || c[0].Silenced == "" || sent() != 0 {
		t.Fatalf("third start: %+v", c)
	}
	logAt("d.log.gz", m(90))
	if c := check(m(91)); len(c) != 1 || c[0].Firing || c[0].Silenced == "" || sent() != 0 {
		t.Fatalf("third resolve: %+v", c)
	}

	// 4. A silence of another rule doesn't touch this one.
	silence(0, 1000, "p95>1s")
	if c := check(m(111)); len(c) != 1 || c[0].Silenced != "" || sent() != 1 {
		t.Fatalf("other rule's silence: %+v", c)
	}
	logAt("e.log.gz", m(115))
	check(m(116))

	// 5. A maintenance window silences everything while it lasts.
	silence(0, 0, "")
	w, err := ParseMaintenance("daily 12:00-13:00")
	if err != nil {
		t.Fatal(err)
	}
	e.opts.Maintenance = []Maintenance{w}
	if c := check(m(136)); len(c) != 1 || !strings.HasPrefix(c[0].Silenced, "maintenance window daily 12:00-13:00, until 10 Dec 13:00") || sent() != 0 {
		t.Fatalf("maintenance: %+v", c)
	}
	if c := check(m(180)); len(c) != 1 || c[0].Silenced != "" || !strings.Contains(c[0].Message, "silence is over") {
		t.Fatalf("after maintenance: %+v", c)
	}
	if ms := e.MaintenanceStatus(m(180)); len(ms) != 1 || ms[0].Active || ms[0].Start != "2026-12-11T12:00:00Z" {
		t.Errorf("maintenance status: %+v", ms)
	}
	if ms := e.MaintenanceStatus(m(150)); len(ms) != 1 || !ms[0].Active || ms[0].End != "2026-12-10T13:00:00Z" {
		t.Errorf("maintenance status now: %+v", ms)
	}
}

func TestSilenceStore(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"), albLine(time.Now().Add(-time.Minute), 200, "10.0.0.1:80", "/", 0.01))
	path := filepath.Join(t.TempDir(), "events", "x.silences.json")
	r, _ := ParseAlertRule("5xx>2%")
	key, err := sealed.NewKey("cache key", "events")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []*sealed.Key{nil, key} {
		os.Remove(path)
		e := open(t, Options{Source: dir, SilencesPath: path, EventsKey: k})
		if _, err := e.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := e.AddSilence(SilenceInput{For: time.Hour}); err == nil {
			t.Fatal("a silence with no rules")
		}
		e.opts.Alerts = []AlertRule{r}
		for _, bad := range []SilenceInput{
			{For: 30 * time.Second},
			{For: 8 * 24 * time.Hour},
			{For: time.Hour, Rule: "p95>1s"},
			{For: time.Hour, Table: "nope"},
			{For: time.Hour, Note: strings.Repeat("x", MaxSilenceNote+1)},
		} {
			if _, err := e.AddSilence(bad); err == nil {
				t.Errorf("%+v: no error", bad)
			}
		}
		s, err := e.AddSilence(SilenceInput{Rule: "5xx>2%", Table: "alb_logs", For: time.Hour, Note: "deploy\n\u202ev2", By: "ana"})
		if err != nil {
			t.Fatal(err)
		}
		if s.Note != "deploy v2" || s.By != "ana" || s.ID == "" {
			t.Errorf("silence: %+v", s)
		}
		if _, err := e.AddSilence(SilenceInput{For: 2 * time.Hour}); err != nil {
			t.Fatal(err)
		}
		if got := e.Status().Silences; len(got) != 2 || got[0].ID != s.ID {
			t.Fatalf("status silences: %+v", got)
		}
		e.checkAlerts(context.Background(), time.Now())
		if a := e.Alerts(); len(a) != 1 || !strings.HasPrefix(a[0].Silenced, "silenced until ") {
			t.Errorf("alerts: %+v", a)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
			t.Errorf("mode %v", fi.Mode())
		}
		if (k != nil) != sealed.IsSealed(b) || (k != nil && strings.Contains(string(b), "deploy")) {
			t.Fatalf("sealed %v: %q", k != nil, b)
		}

		// Read back by the next run.
		e2 := open(t, Options{Source: dir, SilencesPath: path, EventsKey: k, Alerts: []AlertRule{r}})
		if got := e2.Silences(); len(got) != 2 || got[0].Note != "deploy v2" {
			t.Fatalf("read back: %+v", got)
		}
		if err := e2.EndSilence(s.ID); err != nil {
			t.Fatal(err)
		}
		if err := e2.EndSilence(s.ID); !errors.Is(err, ErrNoSilence) {
			t.Fatalf("ended twice: %v", err)
		}
		if got := e2.Silences(); len(got) != 1 {
			t.Fatalf("after end: %+v", got)
		}
	}

	// A sealed file is not read by a run without the key (or with another),
	// and is then not overwritten.
	e := open(t, Options{Source: dir, SilencesPath: path, Alerts: []AlertRule{r}})
	if len(e.Silences()) != 0 {
		t.Fatal("read a sealed file without the key")
	}
	if _, err := e.AddSilence(SilenceInput{For: time.Hour}); err == nil || !strings.Contains(err.Error(), "can't read the saved silences") {
		t.Fatalf("overwrote a file it can't read: %v", err)
	}
	// Moved over the events file's name, it is not taken for one: it is
	// sealed for silences only.
	b, _ := os.ReadFile(path)
	if _, err := key.Open(b); err == nil {
		t.Fatal("a silences file opens as an events file")
	}
}
