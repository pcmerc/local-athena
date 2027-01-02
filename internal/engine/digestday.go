package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A digest on demand: of a day, or of the last 24 hours of the logs, for
// the digest command and for the page.

var (
	// ErrDayNotOver means a digest was asked for of a day that is still
	// going on, or to come.
	ErrDayNotOver = errors.New("that day isn't over yet, so it can't be compared with one that is")
	// ErrNoEntries means there is nothing in the logs to sum up.
	ErrNoEntries = errors.New("these logs have no entries to sum up")
)

// ParseDay reads a day: YYYY-MM-DD or yesterday, and a time zone after it if
// it isn't UTC's day that is meant. It returns the zero times for "", the
// last 24 hours of the logs.
func ParseDay(s string, now time.Time) (from, to time.Time, err error) {
	f := strings.Fields(s)
	if len(f) == 0 {
		return from, to, nil
	}
	if len(f) > 2 {
		return from, to, fmt.Errorf("%q: give a date, and a time zone after it if you like: 2026-12-15 or '2026-12-15 Europe/Berlin'", short(s))
	}
	loc := time.UTC
	if len(f) == 2 {
		if loc, err = TimeZone(f[1]); err != nil {
			return from, to, fmt.Errorf("%q: %w", short(s), err)
		}
	}
	y, m, d := now.In(loc).Date()
	switch strings.ToLower(f[0]) {
	case "today":
	case "yesterday":
		d--
	default:
		day, err := time.Parse(time.DateOnly, f[0])
		if err != nil || day.Year() < 1970 || day.Year() > 2200 {
			return from, to, fmt.Errorf("%q: give a date as YYYY-MM-DD, or yesterday", short(s))
		}
		y, m, d = day.Date()
	}
	from, to = time.Date(y, m, d, 0, 0, 0, 0, loc), time.Date(y, m, d+1, 0, 0, 0, 0, loc)
	if to.After(now) {
		return time.Time{}, time.Time{}, fmt.Errorf("%q: %w", short(s), ErrDayNotOver)
	}
	return from, to, nil
}

// TimeZone is the time zone of a name.
func TimeZone(z string) (*time.Location, error) {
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

// DigestNow is the digest of [from, to) of tables, made on demand: it says
// nothing of alerts, as nothing watched for any. The zero times are the last
// 24 hours of those logs, told in to's time zone. With redacted, it has labels in place of who it
// names. What a stopped one had by then isn't the day's, so it is an error.
func (e *Engine) DigestNow(ctx context.Context, from, to time.Time, redacted bool, tables ...string) (*Digest, error) {
	digest := e.Digest
	if redacted {
		if e.opts.Redactor == nil {
			return nil, ErrNoRedact
		}
		digest = e.RedactedDigest
	}
	if to.IsZero() {
		newest, err := e.NewestOf(ctx, tables)
		if err != nil {
			return nil, err
		}
		if newest.IsZero() {
			return nil, ErrNoEntries
		}
		to = newest.Add(time.Microsecond).In(to.Location()) // the newest one too
		from = to.Add(-24 * time.Hour)
	}
	d, err := digest(ctx, from, to, tables...)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	d.Unwatched()
	return d, nil
}

// DigestRequest asks for the digest of a day, for the page.
type DigestRequest struct {
	// Day is as ParseDay reads it; "" for the last 24 hours of the logs.
	Day string `json:"day"`
	// Zone is the time zone the day, if it names none itself, and the times
	// told are in, such as Europe/Berlin; "" for UTC.
	Zone string `json:"tz"`
	// Table is the one to sum up; "" for every one.
	Table  string `json:"table"`
	Redact bool   `json:"redact"`
	// Team leaves out what is said of the allowlist, which is the owner's.
	Team bool `json:"-"`
}

// DigestPage is a digest as the page shows it.
type DigestPage struct {
	Title    string    `json:"title"`
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	Redacted bool      `json:"redacted"`
	// Sections: each table's, then the reported addresses that attacked
	// again, and the objectives.
	Sections []DigestSection `json:"sections"`
	// Text is all of it, to copy.
	Text string `json:"text"`
	// Tables are those that can be picked.
	Tables []string `json:"tables"`
}

// DigestSection is what a digest says of one table, or of what Title names:
// Head sums it up. What comes from the logs is in backticks, but for
// addresses (or their labels).
type DigestSection struct {
	Table string   `json:"table,omitempty"`
	Title string   `json:"title,omitempty"`
	Head  string   `json:"head,omitempty"`
	Lines []string `json:"lines"`
}

// DigestPage makes the digest req asks for.
func (e *Engine) DigestPage(ctx context.Context, req DigestRequest, now time.Time) (*DigestPage, error) {
	zone := time.UTC
	if req.Zone != "" {
		var err error
		if zone, err = TimeZone(req.Zone); err != nil {
			return nil, err
		}
	}
	day := strings.TrimSpace(req.Day)
	if day != "" && req.Zone != "" && !strings.ContainsAny(day, " \t") {
		day += " " + req.Zone
	}
	from, to, err := ParseDay(day, now)
	if err != nil {
		return nil, err
	}
	if to.IsZero() {
		to = to.In(zone)
	}
	have := e.DigestTables()
	tables := have
	if req.Table != "" {
		if !slices.Contains(have, req.Table) {
			return nil, fmt.Errorf("no digest of %q", short(req.Table))
		}
		tables = []string{req.Table}
	}
	if len(have) == 0 {
		return nil, ErrNoDashboard
	}
	d, err := e.DigestNow(ctx, from, to, req.Redact, tables...)
	if err != nil {
		return nil, err
	}
	if req.Team {
		d.KnownGood = nil
	}
	return &DigestPage{Title: d.head(), From: d.From.UTC(), To: d.To.UTC(), Redacted: d.Redacted, Sections: d.sections(), Text: strings.Join(d.Lines(), "\n") + "\n", Tables: have}, nil
}

// sections is the digest a table at a time.
func (d *Digest) sections() []DigestSection {
	out := []DigestSection{}
	add := func(table string, lines []string) {
		s := DigestSection{Table: table, Head: strings.TrimPrefix(lines[0], table+": "), Lines: []string{}}
		for _, l := range lines[1:] {
			s.Lines = append(s.Lines, strings.TrimSpace(l))
		}
		out = append(out, s)
	}
	for _, t := range d.Tables {
		add(t.Table, t.lines(d.To.Location()))
	}
	for _, b := range d.Boards {
		add(b.Table, b.lines(d.To.Location()))
	}
	if opened := foundLine(d.Watched); len(opened) > 0 {
		out = append(out, DigestSection{Title: "Watched records", Lines: opened})
	}
	if back := foundLine(d.CameBack); len(back) > 0 {
		out = append(out, DigestSection{Title: "Reported addresses", Lines: back})
	}
	if in := append(foundLine(d.GotIn), d.Quiet.lines()...); len(in) > 0 {
		out = append(out, DigestSection{Title: "Blocked addresses", Lines: in})
	}
	if rule := append(foundLine(d.CountriesIn), foundLine(d.TurnedAway)...); len(rule) > 0 {
		out = append(out, DigestSection{Title: "Blocked countries", Lines: rule})
	}
	if known := d.KnownGood.lines(); len(known) > 0 {
		out = append(out, DigestSection{Title: "Allowlist", Lines: known})
	}
	if rest := d.rest(); len(rest) > 0 {
		out = append(out, DigestSection{Title: "Objectives", Lines: rest})
	}
	return out
}
