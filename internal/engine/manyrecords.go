package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// Users who opened far more records on a day than they do on others: a
// colleague who looks up a whole ward, or someone with their password.
// Walking (taking.go) compares addresses with one another over an hour, so
// it sees no single user of a shared office, nor one who takes their time.
// This compares each user with their own earlier days.
//
// Who asked for a record is as in recordusers.go, and only requests that are
// likely theirs count: of several at one address with the same browser, the
// last one named there would get everybody's. A day is counted once and
// kept, as who was flagged is (offenders.go): a user, a day, a kind of record
// (/patients/{n}) and a number, no path and no address. It goes with the logs
// too, and isn't there with --lazy.

const (
	// How many records of a kind each user opened on a day, by log, and the
	// days read.
	openedTable     = "_local_athena_opened"
	openedDaysTable = "_local_athena_opened_days"
	// openedVersion changes when how they are counted does.
	openedVersion = "1"
	openedLimit   = 20000 // of a day

	// Far more than usual: so many different records of a kind, so many
	// times the user's usual day, and so many times their busiest. Known are
	// those that opened some on so many of the recordDays days before, and
	// kinds that anybody did.
	manyRecords = 30
	manyTimes   = 3
	manyOver    = 1.5
	manyDays    = 5
	// manyLate is how long after a user stopped an alert still tells of them:
	// the day may not be counted again at once.
	manyLate = time.Hour
	// openedWait is how long the board waits for the days to be read.
	openedWait = 1500 * time.Millisecond
)

// errNoOpened is what the rule says with --lazy.
var errNoOpened = errors.New("how many records each user opened on a day is kept in the cache, and with --lazy there is none")

// dropOpened removes what is counted of a table: of all, where the log
// names the users.
func (e *Engine) dropOpened(ctx context.Context, table string) error {
	e.opened.write.Lock()
	defer e.opened.write.Unlock()
	e.opened.epoch++
	e.opened.forget()
	of := " WHERE src = " + logformat.SQLString(table)
	if log := e.logTable(); log != nil && log.name == table {
		of = ""
	}
	return e.exec(ctx, "DELETE FROM "+openedTable+of, "DELETE FROM "+openedDaysTable+of)
}

// openedSQL are the records each user opened in [from, to) of t's logs,
// once each: who, kind, code for one that is hidden, and first and last.
func (e *Engine) openedSQL(t, log *tableSet, from, to time.Time) string {
	return e.askersSQL(recordsAsked{t: t, log: log, from: from, to: to, got: true, sure: true}) + `, opened AS MATERIALIZED (
  SELECT who, shape AS kind, code, CASE WHEN code IS NULL THEN p END AS p, CASE WHEN code IS NULL THEN q END AS q, min(time) AS first, max(time) AS last
  FROM whose
  WHERE sure AND who IN (SELECT who FROM named) AND NOT contains(who, ` + alb.SQLString(hidepaths.Hidden) + `) AND ` + oneRecord + `
  GROUP BY ALL
)`
}

// A userDay is how many records of a kind a user opened on a day.
type userDay struct {
	who, kind   string
	records     int64
	first, last time.Time
}

func (e *Engine) openedOn(ctx context.Context, t, log *tableSet, day time.Time) (out []userDay, err error) {
	rows, err := e.db.QueryContext(ctx, e.openedSQL(t, log, day, day.AddDate(0, 0, 1))+`
SELECT who, kind, `+different("")+` AS records, min(first), max(last)
FROM opened
GROUP BY who, kind
ORDER BY records DESC, who, kind
LIMIT `+strconv.Itoa(openedLimit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d userDay
		if err := rows.Scan(&d.who, &d.kind, &d.records, &d.first, &d.last); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// An openedDay is a day of a log, and what was counted of it.
type openedDay struct {
	t              *tableSet
	at             time.Time
	n, read        int64 // requests: there are, and were when it was read
	named, readAlt int64 // lines that name who was in, as of then
	have           bool
	readAt         time.Time
	took           time.Duration
}

// half is half a day: who was in counts for so long.
const half = 12 * time.Hour

// openedTodo are the days of [from, to) of t's logs to count, the newest
// first. early says that one was only just counted, and has new logs since.
func (e *Engine) openedTodo(ctx context.Context, t *tableSet, from, to time.Time, sig string, named map[int64]int64) (todo []openedDay, early bool, err error) {
	rows, err := e.db.QueryContext(ctx, strings.NewReplacer("{t}", t.name, "{days}", openedDaysTable, "{src}", logformat.SQLString(t.name), "{from}", tsLiteral(from), "{to}", tsLiteral(to),
		"{sig}", logformat.SQLString(sig)).Replace(`SELECT CAST(coalesce(a.day, b.day) AS TIMESTAMP), coalesce(a.n, 0), coalesce(b.n, 0), coalesce(b.named, 0), coalesce(b.sig = {sig}, false), b.read_at, coalesce(b.ms, 0)
FROM (SELECT CAST(time AS DATE) AS day, count(*) AS n FROM {t} WHERE time >= {from} AND time < {to} GROUP BY 1) a
  FULL JOIN (SELECT * FROM {days} WHERE src = {src} AND day >= CAST({from} AS DATE) AND day < CAST({to} AS DATE)) b ON a.day = b.day
ORDER BY 1 DESC`))
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var days []openedDay
	for rows.Next() {
		d := openedDay{t: t}
		var at sql.NullTime
		var ms int64
		if err := rows.Scan(&d.at, &d.n, &d.read, &d.readAlt, &d.have, &at, &ms); err != nil {
			return nil, false, err
		}
		d.at, d.readAt, d.took = d.at.UTC(), at.Time, time.Duration(ms)*time.Millisecond
		for i := range int64(3) { // the half before it, and its own
			d.named += named[d.at.Unix()/int64(half.Seconds())-1+i]
		}
		days = append(days, d)
	}
	now := time.Now().UTC()
	for i, d := range days {
		// The first days there are, when they have less than they had: --keep
		// is taking them, an hour at a time.
		going := d.n > 0 && d.n <= d.read && d.named <= d.readAlt && i >= len(days)-2
		switch {
		case d.have && (d.n == d.read && d.named == d.readAlt || going):
		case d.have && d.n > 0 && !now.Before(d.readAt) && now.Sub(d.readAt) < min(recordAgain, 20*d.took):
			early = true
		default:
			todo = append(todo, d)
		}
	}
	return todo, early, rows.Err()
}

// readOpened brings the counts up to date over the days of [from, to), and,
// where anyone opened many then, over the recordDays before.
func (e *Engine) readOpened(ctx context.Context, from, to time.Time, left func(n int)) error {
	r := &e.opened
	r.mu.Lock()
	defer r.mu.Unlock()
	log := e.logTable()
	tables, err := e.recordTables("")
	if err != nil || log == nil {
		return nil // nothing to count
	}
	from, to = utcDay(from), utcDay(to.Add(-time.Microsecond)).AddDate(0, 0, 1)
	sig := openedVersion + " " + e.opts.Routes.Signature()
	key := fmt.Sprintf("%d %s %s %s", e.loads(), from, to, sig)
	r.stateMu.Lock()
	same := r.done[log.name] == key
	r.stateMu.Unlock()
	if same {
		return nil
	}
	r.write.Lock()
	epoch := r.epoch
	r.write.Unlock()

	before := from.AddDate(0, 0, -recordDays)
	named := map[int64]int64{}
	err = e.eachRow(ctx, fmt.Sprintf(`SELECT epoch_us(time) // %d AS half, count(*) AS n
FROM %s
WHERE time >= %s AND time < %s AND login IS NOT NULL AND login <> 'failed' AND username IS NOT NULL AND client_ip IS NOT NULL
GROUP BY 1`, half.Microseconds(), log.name, tsLiteral(before.Add(-half)), tsLiteral(to)), nil, func(_ func(string) string, num func(string) int64) {
		named[num("half")] = num("n")
	})
	if err != nil {
		return err
	}
	early := false
	read := func(from, to time.Time) (ok bool, err error) {
		var todo []openedDay
		for _, t := range tables {
			days, soon, err := e.openedTodo(ctx, t, from, to, sig, named)
			if err != nil {
				return false, err
			}
			todo, early = append(todo, days...), early || soon
		}
		slices.SortStableFunc(todo, func(a, b openedDay) int { return b.at.Compare(a.at) })
		for i, d := range todo {
			left(len(todo) - i)
			began := time.Now()
			var list []userDay
			if d.n > 0 && d.named > 0 {
				if list, err = e.openedOn(ctx, d.t, log, d.at); err != nil {
					return false, err
				}
			}
			if ok, err := e.writeOpened(ctx, d, sig, epoch, list, time.Since(began)); err != nil || !ok {
				return false, err
			}
		}
		return true, nil
	}
	if ok, err := read(from, to); err != nil || !ok {
		return err
	}
	var many bool
	if err := e.db.QueryRowContext(ctx, fmt.Sprintf("SELECT count(*) > 0 FROM %s WHERE day >= CAST(%s AS DATE) AND day < CAST(%s AS DATE) AND records >= %d", openedTable, tsLiteral(from), tsLiteral(to), manyRecords)).Scan(&many); err != nil {
		return err
	}
	if many {
		if ok, err := read(before, from); err != nil || !ok {
			return err
		}
	}
	if !early {
		r.stateMu.Lock()
		r.done[log.name] = key
		r.stateMu.Unlock()
	}
	return nil
}

// writeOpened keeps a day's counts, unless the logs went since it was read.
func (e *Engine) writeOpened(ctx context.Context, d openedDay, sig string, epoch int, list []userDay, took time.Duration) (ok bool, err error) {
	src, on := logformat.SQLString(d.t.name), "DATE '"+d.at.Format(time.DateOnly)+"'"
	stmts := []string{
		"DELETE FROM " + openedTable + " WHERE src = " + src + " AND day = " + on,
		"DELETE FROM " + openedDaysTable + " WHERE src = " + src + " AND day = " + on,
	}
	for part := range slices.Chunk(list, 500) {
		var v []string
		for _, x := range part {
			v = append(v, fmt.Sprintf("(%s, %s, %s, %s, %d, %s, %s)", src, on, alb.SQLString(x.who), alb.SQLString(x.kind), x.records, tsLiteral(x.first), tsLiteral(x.last)))
		}
		stmts = append(stmts, "INSERT INTO "+openedTable+" VALUES "+strings.Join(v, ", "))
	}
	if d.n > 0 {
		stmts = append(stmts, fmt.Sprintf("INSERT INTO %s VALUES (%s, %s, %d, %d, %s, %s, %d)", openedDaysTable, src, on, d.n, d.named, logformat.SQLString(sig), tsLiteral(time.Now()), took.Milliseconds()))
	}
	return e.opened.keep(ctx, e, epoch, stmts)
}

// useOpened brings the counts up to date for what is asked about [from,
// to), as useRecord does.
func (e *Engine) useOpened(ctx context.Context, from, to time.Time, wait time.Duration) error {
	if e.opts.Lazy {
		return errNoOpened
	}
	if !e.opts.Background {
		return e.readOpened(ctx, from, to, func(int) {})
	}
	return e.opened.background(ctx, fmt.Sprint(utcDay(from), utcDay(to.Add(-time.Microsecond))), "how many records users opened on them", wait,
		func(ctx context.Context, left func(int)) error { return e.readOpened(ctx, from, to, left) })
}

// manySQL lists who opened far more records in the range than they usually
// do, with the board's placeholders. usual is the median of the days they
// opened that kind, and most their busiest. end is the end of the range
// (openedEnd); filtered: only those that a line the filter picks names.
func manySQL(end time.Time, filtered bool) string {
	join := "LEFT JOIN"
	if filtered {
		join = "JOIN"
	}
	days := strconv.Itoa(recordDays)
	return `WITH per AS MATERIALIZED (
  -- how many records of a kind each user opened on a day, by the log that has the most
  SELECT day, who, kind, max(records) AS records, min(first) AS first, max(last) AS last
  FROM ` + openedTable + `
  WHERE day BETWEEN CAST({from} AS DATE) - ` + days + ` AND CAST(` + tsLiteral(end.Add(-time.Microsecond)) + ` AS DATE)
  GROUP BY day, who, kind
), many AS MATERIALIZED (
  SELECT * FROM per WHERE records >= ` + strconv.Itoa(manyRecords) + ` AND last >= {from} AND first < ` + tsLiteral(end) + `
), past AS (
  SELECT m.day, m.who, m.kind, CAST(round(median(p.records) FILTER (WHERE p.kind = m.kind)) AS BIGINT) AS usual, max(p.records) FILTER (WHERE p.kind = m.kind) AS most
  FROM many m JOIN per p ON p.who = m.who AND p.day BETWEEN m.day - ` + days + ` AND m.day - 1
  GROUP BY m.day, m.who, m.kind
  HAVING count(DISTINCT p.day) >= ` + strconv.Itoa(manyDays) + `
), known AS (
  -- a kind that is new for everybody is a new page
  SELECT m.day, m.kind
  FROM (SELECT DISTINCT day, kind FROM many) m JOIN per p ON p.kind = m.kind AND p.day BETWEEN m.day - ` + days + ` AND m.day - 1
  GROUP BY m.day, m.kind
  HAVING count(DISTINCT p.day) >= ` + strconv.Itoa(manyDays) + `
), told AS MATERIALIZED (
  SELECT m.*, coalesce(usual, 0) AS usual, coalesce(most, 0) AS most
  FROM many m JOIN past USING (day, who, kind) SEMI JOIN known USING (day, kind)
  WHERE records >= ` + strconv.Itoa(manyTimes) + ` * coalesce(usual, 0) AND records >= ` + sqlNum(manyOver) + ` * coalesce(most, 0)
), names AS (
  SELECT lower(username) AS who, arg_max(username, (time, username)) AS username
  FROM {t}
  WHERE {where_back} AND username IS NOT NULL AND lower(username) IN (SELECT who FROM told)
  GROUP BY 1
)
SELECT coalesce(username, who) AS username, strftime(day, '%Y-%m-%d') AS day, kind AS path, records, usual, most AS most_before,
       strftime(first, '%H:%M') AS first_seen, strftime(last, '%H:%M') AS last_seen
FROM told ` + join + ` names USING (who)`
}

// openedEnd is the end of a range that ends at to, for who opened records in
// it: the end of its last day, where the log that names them ends before. An
// application may say only who logged in, and not what they did since.
func (e *Engine) openedEnd(ctx context.Context, t *tableSet, to time.Time) (time.Time, error) {
	var newest sql.NullTime
	err := e.db.QueryRowContext(ctx, "SELECT max(time) FROM "+t.name).Scan(&newest)
	if err == nil && newest.Valid && newest.Time.Before(to) {
		to = utcDay(to.Add(-time.Microsecond)).AddDate(0, 0, 1)
	}
	return to, err
}

// Those furthest over their usual day first.
const manyOrder = "\nORDER BY records - usual DESC, records DESC, day DESC, username, path"

// openedNote reads the days the panel needs, and says what it lacks.
func (e *Engine) openedNote(ctx context.Context, from, to time.Time) string {
	return e.daysNote(ctx, "how many records users opened on them", func(ctx context.Context) error { return e.useOpened(ctx, from, to, openedWait) })
}

func init() {
	caughtRules["manyrecords"] = &caughtRule{kinds: []string{"cloudwatch"}, window: time.Hour, before: manyDays * 24 * time.Hour, usual: true, since: true,
		one: "user opening far more records than usual", many: "users opening far more records than usual", who: "user",
		found: "opening far more records than on their other days", none: "no user opened far more records than on their other days",
		needs: func(e *Engine) error {
			if e.opts.Lazy {
				return errNoOpened
			}
			return nil
		},
		idle: func(e *Engine, _ time.Time) string {
			if _, err := e.recordTables(""); err != nil {
				return err.Error()
			}
			return ""
		},
		part: (*Engine).manyIn, windows: (*btRun).manyWindows}
}

// manyIn lists who opened far more records than usual on a day they were at
// it in [from, to).
func (e *Engine) manyIn(ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time) (out []newItem, err error) {
	if err := e.useOpened(ctx, from.Add(-manyLate), to, recordWait); err != nil {
		return nil, err
	}
	end, err := e.openedEnd(ctx, t, to)
	if err != nil {
		return nil, err
	}
	err = e.boardRows(ctx, t, about, from.Add(-manyLate), to, manySQL(end, about != DashboardFilter{})+manyOrder+"\nLIMIT "+strconv.Itoa(caughtLimit), func(text func(string) string, num func(string) int64) {
		day, on := text("day"), ""
		if d, err := time.Parse(time.DateOnly, day); err == nil {
			on = " on " + d.Format("Jan 2")
		}
		s := fmt.Sprintf("%s different records in `%s`%s", commas(num("records")), plainPath(text("path")), on)
		if most := num("most_before"); most > 0 {
			s += fmt.Sprintf(", usually %s a day and %s at most", commas(num("usual")), commas(most))
		} else {
			s += ", none of those on their other days"
		}
		out = append(out, newItem{key: strings.Join([]string{strings.ToLower(text("username")), text("path"), day}, "\x00"), text: e.userText(ctx, text("username")) + " (" + s + ")"})
	})
	return out, err
}

// manyWindows are the windows someone had opened enough in to be told of.
func (b *btRun) manyWindows(ctx context.Context, about DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
	out, e := map[int64]bool{}, b.e
	if err := e.useOpened(ctx, start, b.to, recordWait); err != nil {
		return nil, err
	}
	end, err := e.openedEnd(ctx, b.t, b.to)
	if err != nil {
		return nil, err
	}
	need := map[string][]string{} // by day: who, of what, and how many it takes
	err = e.boardRows(ctx, b.t, about, start, b.to, "SELECT lower(username) AS who, * FROM ("+manySQL(end, about != DashboardFilter{})+")", func(text func(string) string, num func(string) int64) {
		n := max(manyRecords, manyTimes*num("usual"), int64(manyOver*float64(num("most_before"))+0.5))
		need[text("day")] = append(need[text("day")], fmt.Sprintf("(%s, %s, %d)", alb.SQLString(text("who")), alb.SQLString(text("path")), n))
	})
	if err != nil {
		return nil, err
	}
	tables, err := e.recordTables("")
	if err != nil {
		return out, nil
	}
	for day, who := range need {
		at, err := time.Parse(time.DateOnly, day)
		if err != nil {
			return nil, err
		}
		for _, t := range tables {
			// Hidden records are fewer here than they count for, so the last
			// one will do then.
			err := e.eachRow(ctx, e.openedSQL(t, e.logTable(), at, at.AddDate(0, 0, 1))+fmt.Sprintf(`
SELECT DISTINCT (epoch_us(min(first)) - %d) // %d AS k
FROM (
  SELECT who, kind, first, least(need, count(*) OVER (PARTITION BY who, kind)) AS need, row_number() OVER (PARTITION BY who, kind ORDER BY first) AS nth
  FROM opened JOIN (VALUES %s) AS n(who, kind, need) USING (who, kind)
)
WHERE nth >= need
GROUP BY who, kind`, start.UnixMicro(), w.Microseconds(), strings.Join(who, ", ")), nil, func(_ func(string) string, num func(string) int64) {
				// Without a line of the log in that window or after it, the
				// last check would have told of it.
				out[min(num("k"), int64(b.to.Sub(start)-1)/int64(w))] = true
			})
			if err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}
