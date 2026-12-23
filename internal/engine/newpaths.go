package engine

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// New paths: the paths (grouped as the dashboard groups them) that a range
// of logs went to and no earlier log line of the table did. Answered ones
// (2xx or 3xx, and with a load balancer from a target rather than one of
// its own redirects) are a new route from a deploy, or something exposed
// that shouldn't be: a /.env that answered 200. The rest are mostly
// scanners probing.
//
// The newpaths alert rule tells of each new answered path in the newest
// logs, newpaths/1h for another window than 15 minutes.

var newPathsRe = regexp.MustCompile(`(?i)^\s*newpaths\s*(?:/\s*([0-9]+)\s*(m|h))?\s*$`)

const (
	defaultNewPathsWindow = 15 * time.Minute
	// newPathsShown: the dashboard's rows of each group.
	newPathsShown = 10
	// newPathsLimit: how many one alert check reads, the most requested first.
	newPathsLimit = 1000
	// newPathsListed: how many an alert names; the rest are counted.
	newPathsListed = 3
)

func parseNewPathsRule(s string) (AlertRule, bool, error) {
	m := newPathsRe.FindStringSubmatch(s)
	if m == nil {
		return AlertRule{}, false, nil
	}
	r := AlertRule{Text: "newpaths", Metric: "newpaths", Above: true, Window: defaultNewPathsWindow}
	if m[1] != "" {
		var ok bool
		if r.Window, ok = ruleWindow(m[1], m[2]); !ok {
			return AlertRule{}, true, fmt.Errorf("alert %q: the window is from 1m to 24h", s)
		}
		if r.Window != defaultNewPathsWindow {
			r.Text += "/" + m[1] + strings.ToLower(m[2])
		}
	}
	return r, true, nil
}

// answeredSQL is SQL that is true for a request answered 2xx or 3xx; with
// a format that logs the target's status, by a target, so a load
// balancer's own redirect (HTTP to HTTPS, which every probe on port 80
// gets) or fixed response doesn't count.
func answeredSQL(spec *logformat.Dash) string {
	s := "coalesce(" + spec.Status + " BETWEEN 200 AND 399, false)"
	if spec.Upstream != "" {
		s += " AND " + spec.Upstream + " IS NOT NULL"
	}
	return "(" + s + ")"
}

// newPathsQuery says what newPathsSQL reads.
type newPathsQuery struct {
	// from: where the range starts; the earlier logs are the rows before it.
	from time.Time
	// hourly: the table's hourly summaries, to read the earlier paths from
	// (and the rows of from's own hour from the table); "" to read every
	// earlier row.
	hourly string
	// pathOf is the dashboard's path grouping of a column p.
	pathOf string
	// answered: only the answered paths, the most requested first, at
	// most limit (for the alert); else the dashboard's two groups,
	// newPathsShown of each.
	answered bool
	limit    int
}

// newPathsSQL is the query for the new paths in the range ({where}, with
// the filters) that no row before it ({conds}, the same filters; {rconds}
// on the summaries) went to: each one's group (answer: answered or not
// answered), path, when first seen, its requests, how many were answered,
// 4xx and 5xx, the statuses and the clients; of_these counts its group.
// Paths that are hidden are not among them ({shown}). Placeholders are the
// dashboard's.
func newPathsSQL(spec *logformat.Dash, o newPathsQuery) string {
	from := tsLiteral(o.from)
	// The paths before the range: each distinct path grouped, as there
	// are far fewer of those than rows.
	earlier := func(where string) string {
		return `SELECT DISTINCT ` + o.pathOf + ` AS path
    FROM (SELECT DISTINCT {raw_path} AS p FROM {t} WHERE ` + where + ` AND {conds})`
	}
	seen := earlier("time < " + from)
	if o.hourly != "" {
		hour := tsLiteral(o.from.Truncate(time.Hour))
		seen = `SELECT key AS path FROM ` + o.hourly + ` WHERE dim = 'path' AND hour < ` + hour + ` AND {rconds}
    UNION
    ` + earlier("time >= "+hour+" AND time < "+from)
	}
	tail := `SELECT CASE WHEN answered > 0 THEN 'answered' ELSE 'not answered' END AS answer,
       path, first_seen, requests, answered, "4xx", "5xx", statuses, clients,
       count(*) OVER (PARTITION BY answered > 0) AS of_these
FROM fresh
QUALIFY row_number() OVER (PARTITION BY answered > 0 ORDER BY requests DESC, path) <= ` + strconv.Itoa(newPathsShown) + `
ORDER BY answered > 0 DESC, requests DESC, path`
	if o.answered {
		tail = `SELECT 'answered' AS answer, path, first_seen, requests, answered, "4xx", "5xx", statuses, clients,
       count(*) OVER () AS of_these
FROM fresh
WHERE answered > 0
ORDER BY requests DESC, path
LIMIT ` + strconv.Itoa(o.limit)
	}
	return `WITH cur AS (
  SELECT {path} AS path, time, {status} AS status, ` + answeredSQL(spec) + ` AS ok, {client} AS client
  FROM {t}
  WHERE {where} AND {shown}
), seen AS (
  ` + seen + `
), fresh AS (
  SELECT path, min(time) AS first_seen, count(*) AS requests,
         count(*) FILTER (WHERE ok) AS answered,
         count(*) FILTER (WHERE status BETWEEN 400 AND 499) AS "4xx",
         count(*) FILTER (WHERE status >= 500) AS "5xx",
         array_to_string(list_sort(list(DISTINCT status) FILTER (WHERE status IS NOT NULL)), ', ') AS statuses,
         count(DISTINCT client) AS clients
  FROM cur ANTI JOIN seen USING (path)
  GROUP BY path
)
` + tail
}

// A newPath is one new path an alert check found.
type newPath struct {
	path               string
	requests, answered int64
	clients            int64
	statuses           string
}

// String says what it is: the path, in a code span (where chat apps make
// no links or mentions of it), one line, no backticks of its own, cut
// short; then its statuses and how many asked.
func (p newPath) String() string {
	s := "`" + plainPath(p.path) + "`"
	var what []string
	if st := statusesText(p.statuses); st != "" {
		what = append(what, st)
	}
	what = append(what, plural(p.requests, "request")+" from "+plural(p.clients, "client"))
	return s + " (" + strings.Join(what, "; ") + ")"
}

// statusesText is the statuses column as an alert shows it: the numbers
// alone, and only the first few.
func statusesText(s string) string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if _, err := strconv.Atoi(f); err != nil || len(f) > 3 {
			continue
		}
		if len(out) == 4 {
			out = append(out, "…")
			break
		}
		out = append(out, f)
	}
	return strings.Join(out, ", ")
}

// newPathsFields fills newPathsSQL's placeholders for a table, with no
// filters.
func (e *Engine) newPathsFields(t *tableSet, where string) func(string) string {
	spec := t.format.Dash
	fields := strings.NewReplacer("{path}", e.pathSQL(spec.Path), "{raw_path}", spec.Path, "{shown}", e.notHidden(spec.Path),
		"{status}", spec.Status, "{client}", spec.Client)
	fill := strings.NewReplacer("{t}", t.name, "{where}", where, "{conds}", "true", "{rconds}", "true")
	return func(s string) string { return fill.Replace(fields.Replace(s)) }
}

// newPathsIn lists the paths answered in [from, to) of a table's logs that
// no earlier log line went to, the most requested first.
func (e *Engine) newPathsIn(ctx context.Context, t *tableSet, from, to time.Time) ([]newPath, error) {
	o := newPathsQuery{from: from, pathOf: e.pathSQL("p"), answered: true, limit: newPathsLimit}
	if e.hasHourly(t.name) {
		o.hourly = hourlyTable(t.name)
	}
	where := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))
	q := e.newPathsFields(t, where)(newPathsSQL(t.format.Dash, o))
	res, err := e.Query(ctx, q, newPathsLimit, "")
	if err != nil {
		return nil, err
	}
	return newPathsOf(res), nil
}

// newPathsOf reads newPathsSQL's rows.
func newPathsOf(res *Result) []newPath {
	idx := map[string]int{}
	for i, c := range res.Columns {
		idx[c] = i
	}
	text := func(r []any, col string) string {
		i, ok := idx[col]
		if !ok || r[i] == nil {
			return ""
		}
		return TextValue(r[i], res.Types[i])
	}
	num := func(r []any, col string) int64 {
		n, _ := strconv.ParseInt(text(r, col), 10, 64)
		return n
	}
	var out []newPath
	for _, r := range res.Rows {
		out = append(out, newPath{path: text(r, "path"), requests: num(r, "requests"), answered: num(r, "answered"),
			clients: num(r, "clients"), statuses: text(r, "statuses")})
	}
	return out
}

func newPathItems(list []newPath) []newItem {
	out := make([]newItem, len(list))
	for i, p := range list {
		out[i] = newItem{key: p.path, text: p.String()}
	}
	return out
}

// newPathsText says what a check found: the first few new answered paths,
// and how many more.
func newPathsText(fresh []newItem) string {
	return freshText(fresh, "new answered path", "no new answered paths", newPathsListed)
}

// checkNewPaths measures a newpaths rule on one table and updates its
// state, adding to changes what started, came again or stopped.
func (e *Engine) checkNewPaths(ctx context.Context, r AlertRule, t *tableSet, now time.Time, changes *[]AlertChange) {
	var lo, hi *time.Time
	err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name).Scan(&lo, &hi)
	win := fmtWindow(r.Window)
	var (
		list   []newPath
		newest time.Time
	)
	if err == nil && hi != nil {
		newest = hi.UTC()
		from := newest.Add(-r.Window)
		if !from.After(lo.UTC()) {
			// Every path would be new: too little to go on.
			e.alertUnknown(r, t, "no logs before the newest "+win+" to compare with")
			return
		}
		// The newest window, up to and with the newest log line.
		list, err = e.newPathsIn(ctx, t, from, newest.Add(time.Microsecond))
	}
	detail := fmt.Sprintf("%s answered in the newest %s of logs that no earlier log line went to", plural(int64(len(list)), "path"), win)
	if len(list) == 0 {
		detail = "no path answered in the newest " + win + " of logs is new"
	}
	e.checkFresh(r, t, now, changes, newPathItems(list), newest, err, newPathsText, detail)
}

// alertUnknown notes that a check had too little to go on: the rule stays
// as it was.
func (e *Engine) alertUnknown(r AlertRule, t *tableSet, detail string) {
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	key := alertKey(r.Text, t.name)
	st := e.alertState[key]
	if st == nil {
		st = &alertState{}
		e.alertState[key] = st
	}
	st.err, st.detail, st.value, st.hasNum = "", detail, "", false
}

// ---------------------------------------------------------------- replay

// replayNewPaths replays a newpaths rule, a check per window, end to end:
// a path is new in the window its first log line falls in, and told of if
// it was answered in that window.
func (b *btRun) replayNewPaths(ctx context.Context, r AlertRule, res *Backtest) error {
	w := r.Window
	res.EverySeconds = int(w / time.Second)
	addNote(res, "windows end to end, not overlapping")
	start := b.from.Truncate(w)
	spec := b.t.format.Dash
	q := b.e.newPathsFields(b.t, "true")(`WITH r AS (
  SELECT {path} AS path, time, {status} AS status, ` + answeredSQL(spec) + ` AS ok, {client} AS client
  FROM {t}
  WHERE time IS NOT NULL AND {shown}
), f AS (
  SELECT path, time_bucket(INTERVAL '` + strconv.FormatInt(int64(w/time.Second), 10) + ` seconds', min(time), ` + tsLiteral(start) + `) AS win
  FROM r
  GROUP BY path
  HAVING min(time) >= ` + tsLiteral(start) + ` AND min(time) < ` + tsLiteral(b.to) + `
)
SELECT win, path, count(*) AS requests, count(*) FILTER (WHERE ok) AS answered,
       array_to_string(list_sort(list(DISTINCT status) FILTER (WHERE status IS NOT NULL)), ', ') AS statuses,
       count(DISTINCT client) AS clients
FROM r JOIN f USING (path)
WHERE r.time < f.win + INTERVAL '` + strconv.FormatInt(int64(w/time.Second), 10) + ` seconds'
GROUP BY win, path
HAVING count(*) FILTER (WHERE ok) > 0
ORDER BY win, requests DESC, path`)
	rows, err := b.e.db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	found := map[int64][]newItem{}
	for rows.Next() {
		var (
			win time.Time
			p   newPath
		)
		if err := rows.Scan(&win, &p.path, &p.requests, &p.answered, &p.statuses, &p.clients); err != nil {
			return err
		}
		k := int64(win.UTC().Sub(start) / w)
		if len(found[k]) < newPathsLimit {
			found[k] = append(found[k], newItem{key: p.path, text: p.String()})
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// The window the first log line falls in has nothing earlier to
	// compare with.
	if !start.After(b.first) {
		res.Unknown, res.UnknownWhy = 1, "the first window has no earlier logs to compare with"
	}
	return b.replayFresh(r, res, start, func(k int64, lo, _ time.Time) ([]newItem, error) {
		if !lo.After(b.first) {
			return nil, nil
		}
		return found[k], nil
	}, newPathsText)
}
