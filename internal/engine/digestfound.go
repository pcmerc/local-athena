package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// DigestFound is what one of the checks behind the security alerts found in
// a table over a digest's day: clients walking through records, port
// scans, DNS tunnels, accounts used from a new place.
type DigestFound struct {
	Rule  string `json:"rule"` // the alert rule that tells of these: walking, vpc scans
	Count int    `json:"count"`
	// Top are the first few, as an alert says them.
	Top []string `json:"top,omitempty"`
	// Error is why it couldn't be looked for.
	Error string `json:"error,omitempty"`
}

const digestFound = 3 // how many of each a digest names

const digestLate = "it took too long"

// addFound looks for these in each table of a digest. It is done last and
// stops a little before ctx does: they read the logs once each, and on a
// day with very many the rest of the digest goes out without them.
func (e *Engine) addFound(ctx context.Context, d *Digest) error {
	sctx := ctx
	if end, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		sctx, cancel = context.WithTimeout(ctx, time.Until(end)*9/10)
		defer cancel()
	}
	e.addWatched(sctx, d)
	e.addCameBack(sctx, d)
	e.addBlocked(sctx, d)
	e.addRule(sctx, d)
	e.addKnown(sctx, d)
	told := map[string]bool{}
	for _, t := range e.tablesNow() {
		for i := range d.Tables {
			if dt := &d.Tables[i]; dt.Table == t.name && dt.Requests > 0 && dt.Error == "" {
				dt.Found = e.foundIn(sctx, t, d.From, d.To, told)
			}
		}
		for i := range d.Boards {
			if db := &d.Boards[i]; db.Table == t.name && db.Count > 0 && db.Error == "" {
				db.Found = e.foundIn(sctx, t, d.From, d.To, told)
			}
		}
	}
	e.addQuiet(sctx, d)
	return ctx.Err()
}

// foundIn is what security's rules find in [from, to) of a table: as their
// panels do for that day. The suspicious clients, CloudTrail's findings
// and the known-bad addresses have lines of their own; what lacks a
// setting or a list isn't looked for. Watched records that were opened,
// reported addresses that attacked again, and blocked ones that got in, are
// told of once for all the tables (addWatched, addCameBack, addBlocked, addRule). told is what the tables before this one had of the
// rules that tell of a thing once.
func (e *Engine) foundIn(ctx context.Context, t *tableSet, from, to time.Time, told map[string]bool) (out []DigestFound) {
	for _, s := range securityRules {
		r, err := ParseAlertRule(s)
		if err != nil {
			continue
		}
		c := caughtRules[r.Metric]
		if c == nil || c.across || !r.watches(t) || c.needs != nil && c.needs(e) != nil {
			continue
		}
		list, err := e.foundBy(ctx, c, r, t, from, to)
		if c.once {
			list = slices.DeleteFunc(list, func(it newItem) bool {
				key := r.Text + "\x00" + it.key
				was := told[key]
				told[key] = true
				return was
			})
		}
		if f, ok := foundOf(ctx, r.Text, list, err); ok {
			out = append(out, f)
		}
	}
	return out
}

// foundOf is what a rule found, or why it couldn't look, for a digest; ok is
// false if there is nothing to say.
func foundOf(ctx context.Context, rule string, list []newItem, err error) (f DigestFound, ok bool) {
	f = DigestFound{Rule: rule, Count: len(list)}
	switch {
	case ctx.Err() != nil:
		f.Error = digestLate
	case err != nil:
		f.Error = err.Error()
	case len(list) == 0:
		return f, false
	}
	for _, it := range list[:min(len(list), digestFound)] {
		f.Top = append(f.Top, it.text)
	}
	return f, true
}

func (e *Engine) foundBy(ctx context.Context, c *caughtRule, r AlertRule, t *tableSet, from, to time.Time) ([]newItem, error) {
	if c.before > 0 {
		var lo *time.Time
		if err := e.db.QueryRowContext(ctx, "SELECT min(time) FROM "+t.name).Scan(&lo); err != nil || lo == nil {
			return nil, err
		}
		if c.newFrom(from, to).Sub(*lo) < c.before {
			return nil, nil // nothing before the day to tell what is new in it
		}
	}
	if c.ready != nil {
		if err := c.ready(e, ctx, t, from, to); err != nil {
			return nil, err
		}
	}
	return c.find(e, ctx, r, t, from, to)
}

// foundLines are what was found as a digest's lines, and one for each
// reason some of it couldn't be looked for.
func foundLines(found []DigestFound) (out []string) {
	var whys []string
	not := map[string][]string{}
	for _, f := range found {
		r, err := ParseAlertRule(f.Rule)
		c := caughtRules[r.Metric]
		if err != nil || c == nil {
			continue
		}
		if f.Error != "" {
			if not[f.Error] == nil {
				whys = append(whys, f.Error)
			}
			not[f.Error] = append(not[f.Error], c.many)
			continue
		}
		n, what := commas(int64(f.Count)), c.many
		if f.Count == 1 {
			what = c.one
		} else if f.Count >= caughtLimit {
			n += " or more"
		}
		if c.before > 0 && !c.ahead && !c.usual {
			n += " new"
		}
		line := "  " + n + " " + what + ": " + strings.Join(f.Top, "; ")
		if more := f.Count - len(f.Top); more > 0 {
			line += fmt.Sprintf("; and %s more", commas(int64(more)))
		}
		out = append(out, line)
	}
	for _, why := range whys {
		out = append(out, "  Couldn't look for "+strings.Join(not[why], "; ")+": "+oneLine(why))
	}
	return out
}
