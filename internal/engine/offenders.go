package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// Repeat offenders: a record, in the cache next to the logs, of the clients
// that were flagged on each day of an HTTP log, so that one that keeps
// coming back is told from one that came by once. The suspicious clients'
// score counts those days, a panel lists who was flagged on several, and
// the repeat rule tells of one that is back.
//
// A day is read as the suspicious clients list reads a range, once: a
// finished day isn't read again unless its logs, or what decides who is
// flagged, change. Only days with a score of recordRisk or more are kept,
// so that answers that fail or a burst alone don't make an offender. It
// holds an address (its label, where addresses are hidden), the day, the
// score and for what in fixed words: no path, URL or user agent. It goes
// with the logs: when --keep, cache clear or a changed --hide-paths takes
// those, it takes this too.

const (
	// Who was flagged on a day, and the days read.
	recordTable     = "_local_athena_offenders"
	recordDaysTable = "_local_athena_offender_days"

	// recordVersion changes when what makes a client flagged does.
	recordVersion = "1"
	// recordDays is how many days, up to a range's last, are looked at.
	recordDays = 30
	// recordRisk is the lowest score a day is kept for: one serious thing,
	// or two lesser ones.
	recordRisk = riskSerious
	// recordLimit is how many clients of a day are kept, the highest first.
	recordLimit = 5000
	// recordAgain is how old a day's record must be before its new logs
	// are read: today's changes all the time.
	recordAgain = 15 * time.Minute
	// recordWait is how long a panel waits for the days to be read, with
	// Options.Background.
	recordWait = 4 * time.Second
	// recordPatience is how long one waits without it.
	recordPatience = time.Minute

	repeatDays  = 2 // other days a client was flagged on for a repeat rule to tell of it
	offenderMin = 2 // days a client was flagged on to be listed
)

// recordState is the reading of the record, or of another that is kept a day
// at a time: how many records each user opened (manyrecords.go).
type recordState struct {
	// mu: one reads days at a time. It can take minutes.
	mu sync.Mutex
	// write is held while the tables are written, or dropped; epoch counts
	// the times all tables were dropped, so that what was read before
	// isn't written after: it can hold what is hidden since.
	write sync.Mutex
	epoch int

	stateMu sync.Mutex
	done    map[string]string   // table: what was read last (generation, days, signature)
	running map[string]*reading // what is being read, by table and days

	// ctx ends with the engine, and wg waits for what still reads.
	ctx  context.Context
	stop context.CancelFunc
	wg   sync.WaitGroup
}

// A reading is one of a table's days, in the background. done is closed
// once the days before the range's last are read, or it failed.
type reading struct {
	left int // days before the last still to be read
	err  error
	done chan struct{}
	what string // what is read: who was flagged on them
}

func (r *recordState) init() {
	r.ctx, r.stop = context.WithCancel(context.Background())
	r.done, r.running = map[string]string{}, map[string]*reading{}
}

func (r *recordState) close() {
	r.stateMu.Lock()
	r.stop()
	r.stateMu.Unlock()
	r.wg.Wait()
}

// createRecord makes the record's tables, if they aren't there.
func (e *Engine) createRecord(ctx context.Context) error {
	return e.exec(ctx,
		"CREATE TABLE IF NOT EXISTS "+recordTable+" (src VARCHAR, day DATE, client VARCHAR, risk SMALLINT, kinds VARCHAR, requests BIGINT)",
		"CREATE TABLE IF NOT EXISTS "+recordDaysTable+" (src VARCHAR, day DATE, n BIGINT, sig VARCHAR, read_at TIMESTAMP)",
		"CREATE TABLE IF NOT EXISTS "+openedTable+" (src VARCHAR, day DATE, who VARCHAR, kind VARCHAR, records BIGINT, first TIMESTAMP, last TIMESTAMP)",
		"CREATE TABLE IF NOT EXISTS "+openedDaysTable+" (src VARCHAR, day DATE, n BIGINT, named BIGINT, sig VARCHAR, read_at TIMESTAMP, ms BIGINT)")
}

// dropRecord removes what is recorded of a table.
func (e *Engine) dropRecord(ctx context.Context, table string) error {
	if err := e.dropOpened(ctx, table); err != nil {
		return err
	}
	e.record.write.Lock()
	defer e.record.write.Unlock()
	e.record.epoch++
	e.record.forget()
	src := logformat.SQLString(table)
	return e.exec(ctx, "DELETE FROM "+recordTable+" WHERE src = "+src, "DELETE FROM "+recordDaysTable+" WHERE src = "+src)
}

// forgetDays has the days read again on which f, a finding that was closed
// or is open again, counted against the clients in it: those they were
// flagged on, once it is closed, or else all it can count for.
func (e *Engine) forgetDays(ctx context.Context, f foundFinding, closed bool) error {
	e.record.write.Lock()
	defer e.record.write.Unlock()
	e.record.epoch++
	e.record.forget()
	q := fmt.Sprintf("DELETE FROM %s WHERE day BETWEEN CAST(%s AS DATE) AND CAST(%s AS DATE)", recordDaysTable,
		tsLiteral(utcDay(f.first).AddDate(0, 0, -2)), tsLiteral(utcDay(f.last).AddDate(0, 0, recordDays)))
	var args []any
	if closed {
		q += " AND (src, day) IN (SELECT (src, day) FROM " + recordTable + " WHERE client IN (" + strings.TrimSuffix(strings.Repeat("?, ", len(f.ips)), ", ") + "))"
		for _, ip := range f.ips {
			args = append(args, ip)
		}
	}
	_, err := e.db.ExecContext(ctx, q, args...)
	return err
}

func (r *recordState) forget() {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	r.done = map[string]string{}
}

// recordSignature is what decides who is flagged on a day of t, other than
// its logs. The crawler and known-bad lists change every day, and a
// finished day keeps what they said then: only whether there are any is in
// it. So do the allowlist's entries for a whole client, who is left out
// where the record is read.
func (e *Engine) recordSignature(t *tableSet, allow *allowlist.List) string {
	parts := []string{recordVersion, e.opts.Routes.Signature(), fmt.Sprint(e.crawlers(), e.clouds(), e.knownBad(), e.wafTable() != "", e.guardSQL()),
		e.trapSQL(), e.loginSQL(t)}
	if allow != nil {
		for _, i := range allow.Partial {
			parts = append(parts, allow.Entries[i].Text)
		}
	}
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:12])
}

// recordFrom is the first of the recordDays days up to the one that a
// range which ends just before to ends on.
func recordFrom(to time.Time) time.Time {
	return utcDay(to.Add(-time.Microsecond)).AddDate(0, 0, 1-recordDays)
}

func utcDay(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

// readRecord brings the record of t up to date over the days of [from, to),
// the newest first, but the last of the range after the others: whoever
// looks at it has that day's logs at hand. left is told how many of the
// others are still to be read, 0 once none are.
func (e *Engine) readRecord(ctx context.Context, t *tableSet, from, to time.Time, left func(n int)) error {
	r := &e.record
	r.mu.Lock()
	defer r.mu.Unlock()
	from, to = utcDay(from), utcDay(to.Add(-time.Microsecond)).AddDate(0, 0, 1)
	allow, _ := e.allowList()
	sig := e.recordSignature(t, allow)
	key := fmt.Sprintf("%d %s %s %s", e.loads(), from, to, sig)
	r.stateMu.Lock()
	same := r.done[t.name] == key
	r.stateMu.Unlock()
	if same {
		return nil
	}
	r.write.Lock()
	epoch := r.epoch
	r.write.Unlock()

	// What each day holds, and what was read of it.
	type day struct {
		at         time.Time
		n, read    int64
		have, same bool
		readAt     time.Time
	}
	q := strings.NewReplacer("{t}", t.name, "{days}", recordDaysTable, "{src}", logformat.SQLString(t.name), "{from}", tsLiteral(from), "{to}", tsLiteral(to),
		"{sig}", logformat.SQLString(sig)).Replace(`SELECT CAST(coalesce(a.day, b.day) AS TIMESTAMP), coalesce(a.n, 0), coalesce(b.n, 0), b.day IS NOT NULL, coalesce(b.sig = {sig}, false), coalesce(b.read_at, TIMESTAMP '1970-01-01')
FROM (SELECT CAST(time AS DATE) AS day, count(*) AS n FROM {t} WHERE time >= {from} AND time < {to} GROUP BY 1) a
  FULL JOIN (SELECT * FROM {days} WHERE src = {src} AND day >= CAST({from} AS DATE) AND day < CAST({to} AS DATE)) b ON a.day = b.day
ORDER BY 1 DESC`)
	rows, err := e.db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	var days []day
	for rows.Next() {
		var d day
		if err := rows.Scan(&d.at, &d.n, &d.read, &d.have, &d.same, &d.readAt); err != nil {
			rows.Close()
			return err
		}
		days = append(days, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var todo []day
	now, early := time.Now().UTC(), false
	for i, d := range days {
		// The first day there is, when it has fewer logs than it had: --keep
		// is taking it, an hour at a time.
		going := d.n > 0 && d.n < d.read && i == len(days)-1
		switch {
		case d.have && d.same && (d.n == d.read || going):
		case d.have && d.same && d.n > 0 && now.Sub(d.readAt) < recordAgain && !now.Before(d.readAt):
			early = true
		default:
			todo = append(todo, d)
		}
	}
	before := len(todo)
	if before > 0 && todo[0].at.Equal(to.AddDate(0, 0, -1)) {
		todo = append(todo[1:], todo[0])
		before--
	}
	for i, d := range todo {
		left(max(0, before-i))
		var list []recorded
		if d.n > 0 {
			if list, err = e.flaggedOn(ctx, t, d.at, allow); err != nil {
				return err
			}
		}
		if ok, err := e.writeRecord(ctx, t.name, d.at, d.n, sig, epoch, list); err != nil || !ok {
			return err
		}
	}
	if !early {
		r.stateMu.Lock()
		r.done[t.name] = key
		r.stateMu.Unlock()
	}
	return nil
}

// loads counts the loads that changed the logs.
func (e *Engine) loads() uint64 {
	e.statsMu.RLock()
	defer e.statsMu.RUnlock()
	return e.generation
}

// recorded is a client flagged on a day.
type recorded struct {
	client, kinds string
	risk          int64
	requests      int64
}

// flaggedOn are the clients flagged on a day of t's logs, those with a
// score worth keeping. What the allowlist covers whole counts here, and is
// left out where the record is read.
func (e *Engine) flaggedOn(ctx context.Context, t *tableSet, day time.Time, allow *allowlist.List) ([]recorded, error) {
	o := e.suspectOpts(false, recordLimit)
	o.allow, o.geo, o.listed, o.record = allow.PartialOnly(), false, "", true
	o.taking(e, t)
	from, to := tsLiteral(day), tsLiteral(day.AddDate(0, 0, 1))
	q := strings.NewReplacer("{t}", t.name, "{from}", from, "{to}", to, "{where}", "time >= "+from+" AND time < "+to).Replace(
		e.securityFields(t).Replace("SELECT client_ip, kinds, risk, requests FROM (" + suspectsSQL(o) + ")\nWHERE risk >= " + strconv.Itoa(recordRisk)))
	rows, err := e.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []recorded
	for rows.Next() {
		var c *string
		var x recorded
		if err := rows.Scan(&c, &x.kinds, &x.risk, &x.requests); err != nil {
			return nil, err
		}
		if c != nil && *c != "" && *c != "-" {
			x.client = *c
			out = append(out, x)
		}
	}
	return out, rows.Err()
}

// writeRecord keeps who was flagged on a day, unless the tables were
// dropped since it was read: ok is false then.
func (e *Engine) writeRecord(ctx context.Context, table string, day time.Time, n int64, sig string, epoch int, list []recorded) (ok bool, err error) {
	src, on := logformat.SQLString(table), "DATE '"+day.Format(time.DateOnly)+"'"
	stmts := []string{
		"DELETE FROM " + recordTable + " WHERE src = " + src + " AND day = " + on,
		"DELETE FROM " + recordDaysTable + " WHERE src = " + src + " AND day = " + on,
	}
	for len(list) > 0 {
		part := list[:min(len(list), 500)]
		list = list[len(part):]
		var v []string
		for _, x := range part {
			v = append(v, fmt.Sprintf("(%s, %s, %s, %d, %s, %d)", src, on, alb.SQLString(x.client), x.risk, alb.SQLString(x.kinds), x.requests))
		}
		stmts = append(stmts, "INSERT INTO "+recordTable+" VALUES "+strings.Join(v, ", "))
	}
	if n > 0 {
		stmts = append(stmts, fmt.Sprintf("INSERT INTO %s VALUES (%s, %s, %d, %s, %s)", recordDaysTable, src, on, n, logformat.SQLString(sig), tsLiteral(time.Now())))
	}
	return e.record.keep(ctx, e, epoch, stmts)
}

// keep runs stmts, which write a day, unless what it was read from was
// dropped since.
func (r *recordState) keep(ctx context.Context, e *Engine, epoch int, stmts []string) (ok bool, err error) {
	r.write.Lock()
	defer r.write.Unlock()
	if r.epoch != epoch {
		return false, nil
	}
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := txExec(ctx, tx, stmts...); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// errReading is what a rule that needs the record says while it is made.
type errReading struct {
	what string // it is for
	left int    // days to go
}

func (e errReading) Error() string {
	s := "still reading the days before, to see " + e.what
	if e.left > 0 {
		s += ": " + plural(int64(e.left), "day") + " to go"
	}
	return s
}

// useRecord brings the record of t up to date over the days of [from, to).
// With Options.Background it waits for the days before the last, and no
// longer than wait: the rest is read in the background, and errReading says
// so.
func (e *Engine) useRecord(ctx context.Context, t *tableSet, from, to time.Time, wait time.Duration) error {
	if e.opts.Lazy {
		return errNoRecord
	}
	if !e.opts.Background {
		return e.readRecord(ctx, t, from, to, func(int) {})
	}
	return e.record.background(ctx, fmt.Sprintf("%s %s %s", t.name, utcDay(from), utcDay(to.Add(-time.Microsecond))), "who was flagged on them", wait,
		func(ctx context.Context, left func(int)) error { return e.readRecord(ctx, t, from, to, left) })
}

// background reads days, unless what key names is being read already, and
// waits for those before the last, no longer than wait.
func (r *recordState) background(ctx context.Context, key, what string, wait time.Duration, read func(ctx context.Context, left func(n int)) error) error {
	r.stateMu.Lock()
	now := r.running[key]
	if now == nil {
		if err := r.ctx.Err(); err != nil {
			r.stateMu.Unlock()
			return err
		}
		now = &reading{done: make(chan struct{}), what: what}
		r.running[key] = now
		r.wg.Go(func() {
			finish := sync.OnceFunc(func() { close(now.done) })
			defer finish()
			err := read(r.ctx, func(n int) {
				r.stateMu.Lock()
				now.left = n
				r.stateMu.Unlock()
				if n == 0 {
					finish()
				}
			})
			r.stateMu.Lock()
			delete(r.running, key)
			now.err = err
			r.stateMu.Unlock()
		})
	}
	r.stateMu.Unlock()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-now.done:
		r.stateMu.Lock()
		defer r.stateMu.Unlock()
		return now.err
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		r.stateMu.Lock()
		defer r.stateMu.Unlock()
		return errReading{now.what, now.left}
	}
}

// recordNote reads the days up to a range's last for its lists, and says
// what they lack. A run that ends once it has its answer, such as a report,
// waits recordPatience for them; the next goes on from there.
func (e *Engine) recordNote(ctx context.Context, t *tableSet, to time.Time) string {
	return e.daysNote(ctx, "who was flagged on them", func(ctx context.Context) error { return e.useRecord(ctx, t, recordFrom(to), to, recordWait) })
}

// daysNote is what a list lacks of the days that use reads, which are for
// what: it says so, or nothing.
func (e *Engine) daysNote(ctx context.Context, what string, use func(ctx context.Context) error) string {
	within := ctx
	if !e.opts.Background {
		var cancel context.CancelFunc
		within, cancel = context.WithTimeout(ctx, recordPatience)
		defer cancel()
	}
	err := use(within)
	var busy errReading
	switch {
	case err == nil || ctx.Err() != nil:
		return ""
	case errors.As(err, &busy):
		return "Not all earlier days are counted yet: " + busy.Error() + ". Reload in a moment."
	case within.Err() != nil:
		return "Not all earlier days are counted: reading them took more than a minute. The next run goes on from there."
	}
	return "Earlier days are not counted: " + what + " could not be read (" + err.Error() + ")."
}

// errNoRecord is what the repeat rule says with --lazy.
var errNoRecord = errors.New("who was flagged on earlier days is kept in the cache, and with --lazy there is none")

// recordIn is the record's rows of a table over the days a range that ends
// at {to} looks at, with the dashboard's placeholders.
var recordIn = `
  FROM ` + recordTable + `
  WHERE src = '{t}' AND day BETWEEN CAST({to} - INTERVAL 1 MICROSECOND AS DATE) - ` + strconv.Itoa(recordDays-1) + ` AND CAST({to} - INTERVAL 1 MICROSECOND AS DATE)`

// pastSQL is the days each client was flagged on.
var pastSQL = `
  -- the days each client was flagged on, of the 30 up to the range's last
  SELECT client AS client_ip, list(day) AS past_days` + recordIn + `
  GROUP BY client`

// offendersSQL lists the clients of the range that were flagged on several
// days, with the dashboard's placeholders: on how many of the last 30, the
// first and the last, the highest score, and what for.
func offendersSQL(o takingOpts, geo bool) string {
	with, join, not := o.known()
	place := ""
	if geo {
		place = ", geo_country(client_ip) AS country, geo_org(client_ip) AS network"
	}
	return with + `here AS (
  SELECT CAST({client} AS VARCHAR) AS client_ip, count(*) AS requests, max(time) AS last_seen
  FROM {t}` + join + `
  WHERE {where}` + not + `
  GROUP BY 1
),
flagged AS (
  SELECT client AS client_ip, count(*) AS days, max(risk) AS worst, min(day) AS first_day, max(day) AS last_day,
         array_to_string(list_sort(list_distinct(flatten(list(string_split(kinds, ', '))))), ', ') AS what` + recordIn + `
  GROUP BY client
  HAVING count(*) >= ` + strconv.Itoa(offenderMin) + `
)
SELECT client_ip, days, worst AS "highest risk", what, strftime(first_day, '%Y-%m-%d') AS first_day, strftime(last_day, '%Y-%m-%d') AS last_day, requests, last_seen` + place + `
FROM flagged JOIN here USING (client_ip)
WHERE ` + o.notCrawler("client_ip")
}

const offendersOrder = `days DESC, "highest risk" DESC, requests DESC, client_ip`

// repeatersIn lists the clients flagged in [from, to) for something serious
// that were on repeatDays other days too.
func (e *Engine) repeatersIn(ctx context.Context, t *tableSet, from, to time.Time) ([]newItem, error) {
	// suspectsIn reads (from, to].
	list, err := e.suspectsIn(ctx, t, from.Add(-time.Microsecond), to.Add(-time.Microsecond), false)
	if err != nil {
		return nil, err
	}
	var again []suspect
	for _, s := range list {
		if s.days > repeatDays && s.risk-min(riskDays, riskDay*(s.days-1)) >= recordRisk {
			again = append(again, s)
		}
	}
	return suspectItems(again), nil
}
