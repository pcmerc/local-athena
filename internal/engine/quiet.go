package engine

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// The digest's line on addresses of the kept block list that went quiet, so
// that they can come off it (unblock.go): each is told of once, on the day
// it has been on the list for 30 days and no log has seen it for as long.

// DigestQuiet are those addresses.
type DigestQuiet struct {
	Days int `json:"days"` // without a trace of them
	// Count is how many went quiet over the digest's time, and All how many
	// are by its end, with those from before.
	Count int `json:"count"`
	All   int `json:"all"`
	// Top are the first few, with when each was last seen.
	Top []string `json:"top,omitempty"`
	// Error is why it couldn't be looked for.
	Error string `json:"error,omitempty"`
}

// addQuiet adds the addresses on the kept list that went quiet to a digest.
// It says nothing if the logs don't go back far enough to tell, which is so
// for most who keep a week of them.
func (e *Engine) addQuiet(ctx context.Context, d *Digest) {
	l := e.blockedNow()
	if l == nil || e.opts.blockedNeed(e.hide.Load()) != nil {
		return
	}
	// Those quiet since before was went so, and were told of, earlier.
	quiet, was := d.To.AddDate(0, 0, -UnblockDays), d.From.AddDate(0, 0, -UnblockDays)
	var on []keptAddress
	var set []netip.Prefix
	for _, a := range l.Addresses {
		if a.since.Before(quiet) {
			on, set = append(on, a), append(set, a.prefix)
		}
	}
	tells := false
	for _, t := range e.tablesNow() {
		_, sees := e.seenSQL(t, "")
		tells = tells || sees != "" && d.has(t.name)
	}
	if len(on) == 0 || !tells {
		return
	}
	last := make([]time.Time, len(on))
	logs, err := e.lastSeen(ctx, newBlockedSet(set), was, d.To, func(i int, at time.Time, _ string) { last[i] = later(last[i], at) })
	q := &DigestQuiet{Days: UnblockDays}
	switch {
	case ctx.Err() != nil:
		q.Error = digestLate
	case err != nil:
		q.Error = err.Error()
	}
	if q.Error != "" {
		d.Quiet = q
		return
	}
	if anyFar, netFar := farBack(logs, quiet, d.To); !netFar && (!anyFar || behindNetwork(l.Of)) {
		return
	}
	for i, a := range on {
		if !last[i].Before(quiet) {
			continue
		}
		q.All++
		if later(a.since, last[i]).Before(was) {
			continue
		}
		q.Count++
		if len(q.Top) < digestFound {
			when := "last seen on " + last[i].In(d.To.Location()).Format(quietDay)
			if last[i].IsZero() {
				when = "not once since " + a.since.In(d.To.Location()).Format(quietDay)
			}
			q.Top = append(q.Top, shownPrefix(ctx, a.prefix)+" ("+when+")")
		}
	}
	if q.Count > 0 {
		d.Quiet = q
	}
}

const quietDay = "2 Jan"

// lines is what a digest says of them.
func (q *DigestQuiet) lines() []string {
	switch {
	case q == nil:
		return nil
	case q.Error != "":
		return []string{"Couldn't look for blocked addresses that went quiet: " + oneLine(q.Error)}
	}
	s := fmt.Sprintf("%s not seen for %d days: %s", counted(int64(q.Count), "blocked address", "blocked addresses"), q.Days, strings.Join(q.Top, "; "))
	if n := q.Count - len(q.Top); n > 0 {
		s += "; and " + commas(int64(n)) + " more"
	}
	if q.All > q.Count {
		s += fmt.Sprintf(" (%s with those from before)", commas(int64(q.All)))
	}
	them := "it"
	if q.All > 1 {
		them = "them"
	}
	return []string{s + ". To take " + them + " off the list: Check a block… on the page, or local-athena block --unblock"}
}

// lastSeen hands saw when each address of a block list was last seen in
// each log, by their numbers in set, and returns the logs that can tell
// whether somebody was there: only entries of [from, to), and the times of
// what is before to, unless to is zero.
func (e *Engine) lastSeen(ctx context.Context, set blockedSet, from, to time.Time, saw func(i int, at time.Time, table string)) ([]UnblockLog, error) {
	in, all := "", ""
	if !to.IsZero() {
		in, all = " AND "+betweenSQL(from, to), " WHERE time < "+tsLiteral(to)
	}
	logs := []UnblockLog{}
	for _, t := range e.tablesNow() {
		q, sees := e.seenSQL(t, in)
		if q == "" {
			continue
		}
		if err := e.eachWho(ctx, q, func(rows *sql.Rows) error {
			var who string
			var last sql.NullTime
			if err := rows.Scan(&who, &last); err != nil || !last.Valid {
				return err
			}
			set.each(who, func(i int) { saw(i, last.Time.UTC(), t.name) })
			return nil
		}); err != nil {
			return nil, err
		}
		if sees == "" {
			continue
		}
		var lo, hi sql.NullTime
		if err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name+all).Scan(&lo, &hi); err != nil {
			return nil, err
		}
		if lo.Valid && hi.Valid {
			logs = append(logs, UnblockLog{Table: t.name, From: lo.Time.UTC(), To: hi.Time.UTC(), sees: sees})
		}
	}
	return logs, nil
}

// farBack marks the logs that can say that somebody wasn't there from since
// to through, and says whether there are any, and any of the network.
func farBack(logs []UnblockLog, since, through time.Time) (anyFar, netFar bool) {
	for i := range logs {
		l := &logs[i]
		// One that ended before says nothing of the days since.
		l.Far = !l.From.After(since) && through.Sub(l.To) < 24*time.Hour
		anyFar = anyFar || l.Far
		netFar = netFar || l.Far && l.sees == "network"
	}
	return anyFar, netFar
}

// behindNetwork says whether what a list of this kind stops is in the logs
// of the network alone.
func behindNetwork(kind string) bool { return kind == "firewall" || kind == "acl" }
