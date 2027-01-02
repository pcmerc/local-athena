package engine

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// Digest is a day of logs in brief, for the daily digest: for each HTTP
// table the requests, 5xx rate and p95 against the period before, the
// paths with the most 5xx, the suspicious clients, what the other security
// checks found and the deploys; for each table with a board, its own
// figures (digestboard.go) and what those checks found; then the reported
// addresses that attacked again, the period's alerts and how the objectives
// stand.
type Digest struct {
	From   time.Time      `json:"from"`
	To     time.Time      `json:"to"`
	Tables []DigestTable  `json:"tables"`
	Boards []DigestBoard  `json:"boards,omitempty"`
	Alerts []AlertEpisode `json:"alerts,omitzero"`
	SLOs   []SLOStatus    `json:"slos,omitempty"`
	// CameBack: the addresses an abuse report was sent about that attacked
	// again, in any of these tables (cameback.go).
	CameBack *DigestFound `json:"came_back,omitempty"`
	// GotIn: the addresses on the block list that is kept that still got in,
	// to any of these tables (blockkept.go).
	GotIn *DigestFound `json:"got_in,omitempty"`
	// Watched: who opened the records that are watched (watched.go).
	Watched *DigestFound `json:"watched,omitempty"`
	// CountriesIn: the countries that the kept rule blocks that still got in,
	// and TurnedAway the users it may have turned away (countrykept.go).
	CountriesIn *DigestFound `json:"countries_in,omitempty"`
	TurnedAway  *DigestFound `json:"turned_away,omitempty"`
	// KnownGood is how the allowlist and the IP sets that rule leaves alone
	// have come apart (knownkept.go).
	KnownGood *DigestKnown `json:"known_good,omitempty"`
	// Quiet: the addresses on it that none of the logs has seen for 30 days
	// (quiet.go).
	Quiet *DigestQuiet `json:"quiet,omitempty"`
	// Redacted: labels stand in for who it names (digestredact.go).
	Redacted bool `json:"redacted,omitempty"`
	// unwatched: see Unwatched.
	unwatched bool
}

// DigestTable is one table's part of a digest.
type DigestTable struct {
	Table string `json:"table"`
	// Newest is the newest log entry in the table (RFC 3339), "" if none.
	Newest       string   `json:"newest,omitempty"`
	Requests     int64    `json:"requests"`
	S5xx         int64    `json:"requests_5xx"`
	P95          *float64 `json:"p95_seconds"`
	PrevRequests int64    `json:"prev_requests"`
	PrevS5xx     int64    `json:"prev_requests_5xx"`
	PrevP95      *float64 `json:"prev_p95_seconds"`
	// Errors: the paths with the most 5xx, ids folded ({n}, {uuid}).
	Errors []DigestPath `json:"top_5xx_paths"`
	// Causes: what was behind the 5xx, as an Alert has them.
	Causes []string `json:"causes,omitempty"`
	// Suspects counts the suspicious clients (up to MoreSuspects); Top
	// says what the first few did.
	Suspects     int      `json:"suspects"`
	MoreSuspects bool     `json:"more_suspects,omitempty"`
	TopSuspects  []string `json:"top_suspects"`
	// Found: what the other security checks found (digestfound.go).
	Found   []DigestFound `json:"found,omitempty"`
	Deploys int           `json:"deploys"`
	Error   string        `json:"error,omitempty"`
}

// digestDay is how a digest writes a time.
const digestDay = "Mon 2 Jan 15:04"

// DigestPath is a path and its 5xx.
type DigestPath struct {
	Path     string `json:"path"`
	S5xx     int64  `json:"requests_5xx"`
	Requests int64  `json:"requests"`
}

const (
	digestPaths    = 3
	digestSuspects = 3
	maxDigestPath  = 80 // runes of a path a digest shows
)

// Unwatched takes the alerts out: of a digest made on demand, by something
// that watched for none. That it knows of no alert isn't that there was
// none.
func (d *Digest) Unwatched() { d.unwatched, d.Alerts = true, nil }

// inDigest is whether a digest sums t up.
func (t *tableSet) inDigest() bool {
	return t.format.Dash != nil || boardRules[strings.ToLower(t.format.Name)] != nil
}

// DigestTables are the tables a digest sums up.
func (e *Engine) DigestTables() (names []string) {
	for _, t := range e.tablesNow() {
		if t.inDigest() {
			names = append(names, t.name)
		}
	}
	return names
}

// NewestOf is when the newest log entry of tables is from, the zero time
// if they have none.
func (e *Engine) NewestOf(ctx context.Context, tables []string) (time.Time, error) {
	var newest time.Time
	for _, t := range e.tablesNow() {
		if !slices.Contains(tables, t.name) {
			continue
		}
		var hi *time.Time
		if err := e.db.QueryRowContext(ctx, "SELECT max(time) FROM "+t.name).Scan(&hi); err != nil {
			return newest, err
		}
		if hi != nil && hi.After(newest) {
			newest = hi.UTC()
		}
	}
	return newest, nil
}

// Digest sums up [from, to) of every table with a dashboard, or of only
// those named, comparing it with as long a period before. A table that
// can't be read says why in its Error, and the rest still come.
func (e *Engine) Digest(ctx context.Context, from, to time.Time, only ...string) (*Digest, error) {
	if !to.After(from) {
		return nil, fmt.Errorf("the digest period ends before it starts")
	}
	e.refreshClosings(ctx, true)
	d := &Digest{From: from, To: to, Tables: []DigestTable{}, Alerts: []AlertEpisode{}}
	in := func(table string) bool { return len(only) == 0 || slices.Contains(only, table) }
	for _, t := range e.tablesNow() {
		if !t.inDigest() || !in(t.name) {
			continue
		}
		if t.format.Dash == nil {
			db, err := e.digestBoard(ctx, t, from, to)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				db.Error = err.Error()
			}
			d.Boards = append(d.Boards, db)
			continue
		}
		dt, err := e.digestTable(ctx, t, from, to)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			dt.Error = err.Error()
		}
		d.Tables = append(d.Tables, dt)
	}
	for _, ep := range e.AlertHistory() {
		start, err := time.Parse(time.RFC3339, ep.Start)
		if err != nil || !start.Before(to) {
			continue
		}
		if ep.End != "" {
			if end, err := time.Parse(time.RFC3339, ep.End); err == nil && end.Before(from) {
				continue
			}
		}
		d.Alerts = append(d.Alerts, ep)
	}
	slos, err := e.slosAt(ctx, "", to)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// The objectives are left out; the rest of the digest stands.
		slos = nil
	}
	d.SLOs = slices.DeleteFunc(slos, func(s SLOStatus) bool { return !in(s.Table) })
	return d, e.addFound(ctx, d)
}

func (e *Engine) digestTable(ctx context.Context, t *tableSet, from, to time.Time) (DigestTable, error) {
	dt := DigestTable{Table: t.name, Errors: []DigestPath{}, TopSuspects: []string{}}
	spec := t.format.Dash
	prev := from.Add(-to.Sub(from))
	fill := strings.NewReplacer("{t}", t.name, "{status}", spec.Status, "{lat}", spec.Latency,
		"{ok}", "("+spec.Latency+") >= 0", "{path}", e.pathSQL(spec.Path),
		"{prev}", tsLiteral(prev), "{from}", tsLiteral(from), "{to}", tsLiteral(to))
	var lo, hi *time.Time
	if err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name).Scan(&lo, &hi); err != nil {
		return dt, err
	}
	if hi == nil {
		return dt, nil
	}
	dt.Newest = hi.UTC().Format(time.RFC3339)
	q := fill.Replace(`SELECT count(*) FILTER (WHERE cur),
       count(*) FILTER (WHERE cur AND {status} >= 500),
       quantile_cont({lat}, 0.95) FILTER (WHERE cur AND {ok}),
       count(*) FILTER (WHERE NOT cur),
       count(*) FILTER (WHERE NOT cur AND {status} >= 500),
       quantile_cont({lat}, 0.95) FILTER (WHERE NOT cur AND {ok})
FROM (SELECT *, time >= {from} AS cur FROM {t} WHERE time >= {prev} AND time < {to})`)
	if err := e.db.QueryRowContext(ctx, q).Scan(&dt.Requests, &dt.S5xx, &dt.P95,
		&dt.PrevRequests, &dt.PrevS5xx, &dt.PrevP95); err != nil {
		return dt, err
	}
	if dt.Requests == 0 {
		return dt, nil
	}
	if dt.S5xx > 0 {
		rows, err := e.db.QueryContext(ctx, fill.Replace(`SELECT {path} AS p, count(*) FILTER (WHERE {status} >= 500) AS n5, count(*) AS n
FROM {t}
WHERE time >= {from} AND time < {to}
GROUP BY 1
HAVING n5 > 0
ORDER BY n5 DESC, p
LIMIT `+strconv.Itoa(digestPaths)))
		if err != nil {
			return dt, err
		}
		for rows.Next() {
			var p DigestPath
			if err := rows.Scan(&p.Path, &p.S5xx, &p.Requests); err != nil {
				rows.Close()
				return dt, err
			}
			p.Path = plainPath(shown(ctx, "path", p.Path))
			dt.Errors = append(dt.Errors, p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return dt, err
		}
	}
	if dt.S5xx > 0 && !e.opts.NoAlertCauses {
		// The digest stands without them.
		if dt.Causes, _ = e.causes(ctx, t, DashboardFilter{}, "5xx", from, to, to.Location()); ctx.Err() != nil {
			return dt, ctx.Err()
		}
	}
	// (from, to]: near enough [from, to) for a day.
	sus, err := e.suspectsIn(ctx, t, from, to.Add(-time.Microsecond), false)
	if err != nil {
		return dt, err
	}
	dt.Suspects, dt.MoreSuspects = len(sus), len(sus) >= suspectsLimit
	for i, s := range sus {
		if i == digestSuspects {
			break
		}
		dt.TopSuspects = append(dt.TopSuspects, s.String())
	}
	deps, err := e.deploys(ctx, t.name, spec, "", from, to, lo.UTC(), hi.UTC())
	if err != nil {
		return dt, err
	}
	dt.Deploys = len(deps)
	return dt, nil
}

// plainPath is a path as a digest shows it: one line, no backticks (it goes
// in a code span, where chat apps make no links or mentions of it), and
// not too long.
func plainPath(p string) string {
	var b strings.Builder
	n := 0
	for _, r := range p {
		if n == maxDigestPath {
			b.WriteString("…")
			break
		}
		switch {
		case r == '`':
			b.WriteByte('\'')
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
		n++
	}
	if b.Len() == 0 {
		return "(no path)"
	}
	return b.String()
}

// Lines is the digest as text, a line each: a heading, a few lines for each
// table, the alerts and the objectives. Paths and messages, which come from
// the logs, are in backticks (and hold none); all else is local-athena's
// own words, names and numbers.
func (d *Digest) Lines() []string {
	out := []string{d.head()}
	if len(d.Tables) == 0 && len(d.Boards) == 0 {
		out = append(out, "No logs to sum up. The digest covers "+logformat.HTTPLogs+", "+boardLogs+".")
	}
	for _, t := range d.Tables {
		out = append(out, t.lines(d.To.Location())...)
	}
	for _, b := range d.Boards {
		out = append(out, b.lines(d.To.Location())...)
	}
	return slices.Concat(out, foundLine(d.Watched), foundLine(d.CameBack), foundLine(d.GotIn), d.Quiet.lines(), foundLine(d.CountriesIn), foundLine(d.TurnedAway), d.KnownGood.lines(), d.rest())
}

// head is what a digest is of, and from when.
func (d *Digest) head() string {
	return fmt.Sprintf("%s, %s to %s", d.title(), d.From.Format(digestDay), d.To.Format(digestDay+" MST"))
}

// lines is what a digest says of one table: what it has, and a few lines on
// it, indented; times in loc.
func (t *DigestTable) lines(loc *time.Location) []string {
	var out []string
	switch {
	case t.Error != "":
		return []string{fmt.Sprintf("%s: can't sum it up: %s", t.Table, oneLine(t.Error))}
	case t.Requests == 0:
		return []string{noLogsLine(t.Table, t.Newest, loc)}
	}
	parts := []string{commas(t.Requests) + " requests" + change(t.Requests, t.PrevRequests)}
	rate := "5xx " + pct(t.S5xx, t.Requests)
	if t.PrevRequests > 0 {
		rate += " (was " + pct(t.PrevS5xx, t.PrevRequests) + ")"
	}
	parts = append(parts, rate)
	if t.P95 != nil {
		p := "p95 " + fmtSeconds(*t.P95)
		if t.PrevP95 != nil {
			p += " (was " + fmtSeconds(*t.PrevP95) + ")"
		}
		parts = append(parts, p)
	}
	out = append(out, t.Table+": "+strings.Join(parts, " · "))
	if len(t.Errors) > 0 {
		var ps []string
		for _, p := range t.Errors {
			ps = append(ps, fmt.Sprintf("`%s` %s", p.Path, commas(p.S5xx)))
		}
		out = append(out, "  Most 5xx: "+strings.Join(ps, ", "))
	}
	for _, c := range t.Causes {
		out = append(out, "  "+c)
	}
	if t.Suspects > 0 {
		n := strconv.Itoa(t.Suspects)
		if t.MoreSuspects {
			n += " or more"
		}
		line := fmt.Sprintf("  %s suspicious client", n)
		if t.Suspects != 1 {
			line += "s"
		}
		if len(t.TopSuspects) > 0 {
			line += ", such as " + strings.Join(t.TopSuspects, "; ")
		}
		out = append(out, line)
	}
	out = append(out, foundLines(t.Found)...)
	if t.Deploys > 0 {
		out = append(out, "  "+plural(int64(t.Deploys), "target change")+" (deploys, scaling or failing health checks)")
	}
	return out
}

// rest is what a digest says after the logs: the alerts and how the
// objectives stand.
func (d *Digest) rest() []string {
	var out []string
	if len(d.Alerts) == 0 {
		if !d.unwatched {
			out = append(out, "No alerts.")
		}
	} else {
		var as []string
		for _, a := range d.Alerts {
			s := fmt.Sprintf("%s on %s", a.Rule, a.Table)
			if a.End == "" {
				s += " (still firing)"
			} else {
				s += " (" + fmtLasted(time.Duration(a.Seconds*float64(time.Second))) + ")"
			}
			as = append(as, s)
		}
		out = append(out, fmt.Sprintf("%s: %s", plural(int64(len(as)), "alert"), strings.Join(as, ", ")))
	}
	for _, s := range d.SLOs {
		line := fmt.Sprintf("Objective %s on %s: ", s.Name, s.Table)
		switch {
		case s.BudgetLeft == nil:
			line += "no " + s.Unit + " to judge"
		case *s.BudgetLeft >= 1:
			line += fmt.Sprintf("%.0f%% of the error budget left", *s.BudgetLeft)
		case *s.BudgetLeft > 0:
			line += "under 1% of the error budget left"
		default:
			line += "error budget spent"
		}
		out = append(out, line)
	}
	return out
}

// title is what the digest calls itself: Daily when it is sent each day.
func (d *Digest) title() string {
	s := "Daily digest"
	if d.unwatched {
		s = "Digest"
	}
	if d.Redacted {
		s = "Redacted " + strings.ToLower(s)
	}
	return s
}

// change is how a count compares with the period before: " (+4% on the
// period before)".
func change(n, prev int64) string {
	if prev == 0 {
		return ""
	}
	v := 100 * (float64(n) - float64(prev)) / float64(prev)
	if v > -0.5 && v < 0.5 {
		return " (as many as the day before)"
	}
	return fmt.Sprintf(" (%+.0f%% on the day before)", v)
}

// commas writes n with thousands separators: 1,234,567.
func commas(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 200 {
		s = string(r[:199]) + "…"
	}
	return s
}
