package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
)

func TestParseDigest(t *testing.T) {
	for in, want := range map[string]string{
		"09:00":                 "09:00 (this machine's time)",
		" 9:05 ":                "09:05 (this machine's time)",
		"23:59 UTC":             "23:59 UTC",
		"07:30 Europe/Berlin":   "07:30 Europe/Berlin",
		"18:00  America/Denver": "18:00 America/Denver",
	} {
		d, err := parseDigest(in)
		if err != nil || d.String() != want {
			t.Errorf("%q: %v %v, want %q", in, d, err, want)
		}
	}
	for _, in := range []string{"", "9", "9am", "24:00", "12:60", "123:00", "09:00 Mars/Base", "09:00 ../../etc/passwd",
		"09:00 /etc/localtime", `09:00 C:\zone`, "09:00 Europe/Berlin extra", "09:00 " + strings.Repeat("A", 70)} {
		if d, err := parseDigest(in); err == nil {
			t.Errorf("%q: no error (%v)", in, d)
		}
	}
}

func TestDigestTimes(t *testing.T) {
	d, err := parseDigest("09:00 Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	berlin := d.loc
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, berlin)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for now, want := range map[string]string{
		"2026-12-19 08:59": "2026-12-19 09:00",
		"2026-12-19 09:00": "2026-12-20 09:00", // just sent
		"2026-12-19 23:00": "2026-12-20 09:00",
	} {
		if got := d.next(at(now)).Format("2006-01-02 15:04"); got != want {
			t.Errorf("next after %s: %s, want %s", now, got, want)
		}
	}
	// Across the change to summer time the day is 23 hours long.
	to := at("2027-03-28 09:00")
	if from := d.prev(to); to.Sub(from) != 23*time.Hour {
		t.Errorf("summer time: %s to %s", from, to)
	}
	if from := d.prev(at("2026-12-19 09:00")); !from.Equal(at("2026-12-18 09:00")) {
		t.Errorf("prev: %s", from)
	}
}

func TestRunDigests(t *testing.T) {
	d, err := parseDigest("09:00 UTC")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	clock := time.Date(2026, 12, 19, 8, 58, 0, 0, time.UTC)
	steps := []time.Duration{time.Minute, time.Minute, time.Minute, 72 * time.Hour, time.Minute} // the last: a machine waking up three days on
	var sent []string
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		v := clock
		if len(steps) > 0 {
			clock, steps = clock.Add(steps[0]), steps[1:]
		} else {
			cancel()
		}
		return v
	}
	go func() {
		runDigests(ctx, d, time.Millisecond, now, func(from, to time.Time) {
			mu.Lock()
			sent = append(sent, from.Format("02 15:04")+"-"+to.Format("02 15:04"))
			mu.Unlock()
		})
		close(done)
	}()
	<-done
	mu.Lock()
	defer mu.Unlock()
	// 08:58 (start), 08:59, 09:00 sends, 09:01, then three days on: one
	// digest, for the latest day.
	if got := strings.Join(sent, ", "); got != "18 09:00-19 09:00, 21 09:00-22 09:00" {
		t.Errorf("sent: %s", got)
	}
}

func TestDigestMessage(t *testing.T) {
	d := &engine.Digest{}
	m := digestMessage(d, []string{"Daily digest", "No alerts."}, "./logs", time.Now())
	if m.State != "digest" || m.Text != "Daily digest" || len(m.Lines) != 2 || m.Data != d || m.Source != "./logs" {
		t.Errorf("%+v", m)
	}
}
