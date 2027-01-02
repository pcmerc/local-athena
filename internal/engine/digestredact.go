package engine

import (
	"context"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
)

// A redacted digest says the same with labels in place of who it is about,
// to pass on. Its lines are made of values from the logs, and in a sentence
// nothing tells a user's name from a rule's: so each value is redacted, by
// the column it is from, before a line is made of it.

type redactorKey struct{}

// redactorIn is the redactor that what is read with ctx is redacted with,
// or nil.
func redactorIn(ctx context.Context) *redact.Redactor {
	rd, _ := ctx.Value(redactorKey{}).(*redact.Redactor)
	return rd
}

// shown is v, of a column named col, as a line made with ctx may have it.
func shown(ctx context.Context, col, v string) string {
	if rd := redactorIn(ctx); rd != nil && v != "" {
		return rd.Value(redact.ColumnRole(col), v)
	}
	return v
}

// shownIn is the reader of a row's columns, text, for the lines made with
// ctx. A row that names its own filter says by it what its value is.
func shownIn(ctx context.Context, text func(col string) string) func(col string) string {
	rd := redactorIn(ctx)
	if rd == nil {
		return text
	}
	return func(col string) string {
		if key := text("filter_key"); key != "" && col == "value" {
			return rd.Value(redact.FilterRole(key), text(col))
		}
		return shown(ctx, col, text(col))
	}
}

// RedactedDigest is Digest with labels in place of addresses, callers,
// accounts, uploaded files and fingerprints, as other redacted copies have.
func (e *Engine) RedactedDigest(ctx context.Context, from, to time.Time, only ...string) (*Digest, error) {
	rd := e.opts.Redactor
	if rd == nil {
		return nil, ErrNoRedact
	}
	d, err := e.Digest(context.WithValue(ctx, redactorKey{}, rd), from, to, only...)
	if d != nil {
		d.redact(rd)
	}
	return d, err
}

// redact finishes a redacted digest: the objectives, which name a part of
// the logs as it was given, errors, and what is left in the lines that
// looks like an address, an e-mail address or an account.
func (d *Digest) redact(rd *redact.Redactor) {
	d.Redacted = true
	// Alerts are told in the words they were given and found with.
	d.Alerts = nil
	each := func(list []string) {
		for i := range list {
			list[i] = rd.Strays(list[i])
		}
	}
	found := func(list []DigestFound) {
		for i := range list {
			each(list[i].Top)
			list[i].Error = rd.Text(list[i].Error)
		}
	}
	for i := range d.Tables {
		t := &d.Tables[i]
		each(t.Causes)
		each(t.TopSuspects)
		found(t.Found)
		t.Error = rd.Text(t.Error)
	}
	for i := range d.Boards {
		b := &d.Boards[i]
		each(b.Findings)
		each(b.NewErrors)
		found(b.Found)
		b.Error = rd.Text(b.Error)
	}
	for _, f := range []**DigestFound{&d.Watched, &d.CameBack, &d.GotIn, &d.CountriesIn, &d.TurnedAway} {
		if *f != nil {
			x := []DigestFound{**f}
			found(x)
			*f = &x[0]
		}
	}
	if d.Quiet != nil {
		each(d.Quiet.Top)
		d.Quiet.Error = rd.Text(d.Quiet.Error)
	}
	if d.KnownGood != nil { // the rest is numbers
		d.KnownGood.Error = rd.Text(d.KnownGood.Error)
	}
	for i := range d.SLOs {
		redactSLO(rd, &d.SLOs[i].SLO)
	}
}

// redactSLO redacts the route and the part of the logs an objective is for,
// in its name too.
func redactSLO(rd *redact.Redactor, s *SLO) {
	put := func(role redact.Role, v string) {
		for _, p := range []*string{&s.Text, &s.Name, &s.For} {
			*p = strings.ReplaceAll(*p, v, rd.Value(role, v))
		}
	}
	for key, v := range s.Filter.Set() {
		put(redact.FilterRole(key), v)
	}
	if s.Route != "" {
		put(redact.Path, s.Route)
		s.Route = rd.Value(redact.Path, s.Route)
	}
	s.Filter = DashboardFilter{}
	s.Text, s.Name, s.For = rd.Strays(s.Text), rd.Strays(s.Name), rd.Strays(s.For)
}
