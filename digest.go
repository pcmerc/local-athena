package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	// Time zones for --digest, on machines without their own list
	// (Windows, small containers).
	_ "time/tzdata"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/notify"
)

// digestAt is when --digest sends the daily digest: a time of day, on a
// time zone's clock.
type digestAt struct {
	hour, min int
	loc       *time.Location
	zone      string // as given, "" for this machine's clock
}

var digestRe = regexp.MustCompile(`^\s*([0-9]{1,2}):([0-9]{2})(?:\s+(\S+))?\s*$`)

// parseDigest reads a --digest value: HH:MM on this machine's clock, or
// HH:MM and a time zone, as in "09:00 Europe/Berlin" or "18:30 UTC".
func parseDigest(s string) (digestAt, error) {
	m := digestRe.FindStringSubmatch(s)
	if m == nil {
		return digestAt{}, fmt.Errorf("--digest %q: give a time of day, HH:MM, and a time zone after it if you like: 09:00 or '09:00 Europe/Berlin'", s)
	}
	h, _ := strconv.Atoi(m[1])
	mi, _ := strconv.Atoi(m[2])
	if h > 23 || mi > 59 {
		return digestAt{}, fmt.Errorf("--digest %q: %s:%s is not a time of day", s, m[1], m[2])
	}
	d := digestAt{hour: h, min: mi, loc: time.Local}
	if z := m[3]; z != "" {
		loc, err := timeZone(z)
		if err != nil {
			return digestAt{}, fmt.Errorf("--digest %q: %w", s, err)
		}
		d.loc, d.zone = loc, z
	}
	return d, nil
}

// timeZone is the time zone of a name.
func timeZone(z string) (*time.Location, error) {
	// Names only: a path would read some other file.
	if len(z) > 64 || strings.Contains(z, "..") || strings.HasPrefix(z, "/") || strings.Contains(z, `\`) {
		return nil, errors.New("give a time zone by name, such as Europe/Berlin or UTC")
	}
	loc, err := time.LoadLocation(z)
	if err != nil {
		return nil, fmt.Errorf("%q is not a time zone local-athena knows; give one such as Europe/Berlin, America/New_York or UTC", z)
	}
	return loc, nil
}

func (d digestAt) String() string {
	s := fmt.Sprintf("%02d:%02d", d.hour, d.min)
	if d.zone != "" {
		return s + " " + d.zone
	}
	return s + " (this machine's time)"
}

// next is the first digest time after now.
func (d digestAt) next(now time.Time) time.Time {
	n := now.In(d.loc)
	t := time.Date(n.Year(), n.Month(), n.Day(), d.hour, d.min, 0, 0, d.loc)
	if !t.After(n) {
		t = time.Date(n.Year(), n.Month(), n.Day()+1, d.hour, d.min, 0, 0, d.loc)
	}
	return t
}

// prev is the digest time the day before at: where its period starts
// (23 or 25 hours before, across a change of clocks).
func (d digestAt) prev(at time.Time) time.Time {
	a := at.In(d.loc)
	return time.Date(a.Year(), a.Month(), a.Day()-1, d.hour, d.min, 0, 0, d.loc)
}

// runDigests calls send for each day, with its period, until ctx ends. It
// looks at the clock every tick rather than sleeping until the time, so a
// machine that slept, or a clock set right, still gets its digest: one,
// for the latest day, however many it slept through.
func runDigests(ctx context.Context, at digestAt, tick time.Duration, clock func() time.Time, send func(from, to time.Time)) {
	due := at.next(clock())
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := clock()
		if now.Before(due) {
			if due.Sub(now) > 26*time.Hour { // the clock went back a long way
				due = at.next(now)
			}
			continue
		}
		last := due
		for n := at.next(last); !n.After(now); n = at.next(n) {
			last = n
		}
		send(at.prev(last), last)
		due = at.next(now)
	}
}

// digestTimeout bounds the queries of one digest.
const digestTimeout = 5 * time.Minute

// sendDigest makes the digest of [from, to), prints it, and sends it to
// the webhooks.
func sendDigest(parent context.Context, e *engine.Engine, n *notify.Notifier, reports *alertReports, links alertLinks, from, to time.Time, source string) {
	ctx, cancel := context.WithTimeout(parent, digestTimeout)
	defer cancel()
	d, err := e.Digest(ctx, from, to)
	stamp := time.Now().Format("15:04:05")
	if err != nil {
		if ctx.Err() == nil || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			eprintf("%s daily digest not sent: %v\n", stamp, err)
		}
		return
	}
	lines := d.Lines()
	eprintf("%s %s\n", stamp, strings.Join(lines, "\n"+strings.Repeat(" ", len(stamp)+1)))
	m := digestMessage(d, lines, source, time.Now())
	m.Link = links.digest(d)
	if reports != nil {
		reports.sendDigest(parent, d, m)
	} else {
		n.Send(m)
	}
}

func digestMessage(d *engine.Digest, lines []string, source string, now time.Time) notify.Message {
	return notify.Message{State: "digest", Rule: "digest", Text: lines[0], Lines: lines, Data: d, At: now, Source: source}
}
