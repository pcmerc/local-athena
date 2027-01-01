package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// A request in CloudWatch Logs. An application's lines are its own: they
// are about a request when they name it, by the ID the load balancer, the
// API or the CDN gave it, or by its X-Ray trace. A line that does leads to
// the rest of what was logged for the request: every line with the same
// request ID, and all a Lambda function wrote between START and REPORT.

const (
	// traceLogWindow: how far from the request its lines are looked for. A
	// Lambda function can go on for 15 minutes after its caller gave up.
	traceLogWindow = 16 * time.Minute
	traceLogLines  = 500
	traceLogRuns   = 20
	traceLogIDs    = 16
	// traceLogTokens: how many of the IDs in log lines are tried on the
	// requests.
	traceLogTokens = 300
	// traceLogMin is how long an ID must be to be looked for inside
	// messages: a short one is in many by chance.
	traceLogMin = 12
)

// TraceLogs is what was logged while a request was handled.
type TraceLogs struct {
	Table string `json:"table"`
	Title string `json:"title"`
	// Looked are the IDs lines were looked for by, IDs those that some
	// line within WindowSeconds of the request names.
	Looked        []string `json:"looked"`
	IDs           []string `json:"ids"`
	WindowSeconds int      `json:"window_seconds"`
	// Runs are the Lambda invocations among the lines, the first first.
	Runs []LogRun `json:"runs"`
	// Lines are the lines, in order; nil when there are none.
	Lines *TracePart `json:"lines"`
}

// LogRun is one Lambda invocation.
type LogRun struct {
	RequestID string `json:"request_id"`
	Function  string `json:"function"`
	Began     string `json:"began"`
	// From its REPORT line, if there is one.
	DurationMS *float64 `json:"duration_ms"`
	ColdMS     *float64 `json:"cold_ms"`
	MemoryMB   *float64 `json:"memory_mb"`
	MemorySize *float64 `json:"memory_size_mb"`
	TimedOut   bool     `json:"timed_out"`
	Crashed    bool     `json:"crashed"`
	Errors     int64    `json:"errors"`

	group, stream string
	first, last   time.Time
}

// logLine is where log lines name an ID: the ID as they have it, their
// request ID ("" for none) and the first one's time.
type logLine struct {
	id, run string
	at      time.Time
}

// logTable is the table of CloudWatch Logs events, or nil.
func (e *Engine) logTable() *tableSet {
	for _, t := range e.tablesNow() {
		if t.format == logformat.CloudWatch {
			return t
		}
	}
	return nil
}

// logIDs are the forms of a request's IDs that log lines have: an X-Ray
// trace ID alone, without the header around it, and as OpenTelemetry
// writes it, its hex digits alone.
func logIDs(ids []string) []string {
	var out []string
	add := func(id string) {
		if usableID(id) && !slices.Contains(out, id) && len(out) < traceLogIDs {
			out = append(out, id)
		}
	}
	for _, id := range ids {
		xs := xrayIDs(id)
		if len(xs) == 0 {
			add(strings.TrimSpace(id))
		}
		for _, x := range xs {
			add(x)
			add(strings.ReplaceAll(x[2:], "-", ""))
		}
	}
	return out
}

// followable reports whether a line's request ID tells its request from
// others: an application can write anything there.
func followable(id string) bool {
	return len(id) >= 8 && len(id) <= traceMaxID && strings.ContainsAny(id, "0123456789")
}

// namingLines finds the lines of t that name one of ids, between from and
// to (any time if from is zero): one entry per ID and request ID, by time.
func (e *Engine) namingLines(ctx context.Context, t *tableSet, ids []string, from, to time.Time) ([]logLine, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var vals []string
	var args []any
	for i, id := range ids {
		vals = append(vals, fmt.Sprintf("(%d, ?)", i))
		args = append(args, id)
	}
	when := "time IS NOT NULL"
	if !from.IsZero() {
		when = "time BETWEEN " + tsLiteral(from) + " AND " + tsLiteral(to)
	}
	// The ID as the line has it: what is shown and searched for next comes
	// from the logs, not from who asked.
	q := fmt.Sprintf(`WITH ids(n, id) AS (VALUES %s)
SELECT min(n), CASE WHEN length(id) < %d THEN request_id ELSE substr(message, strpos(message, id), length(id)) END AS named,
       coalesce(request_id, ''), min(time)
FROM (SELECT time, request_id, message FROM %s WHERE %s) l
JOIN ids ON CASE WHEN length(id) < %d THEN request_id = id ELSE contains(message, id) END
GROUP BY 2, 3
ORDER BY 4, 1
LIMIT 100`, strings.Join(vals, ", "), traceLogMin, t.name, when, traceLogMin)
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		return nil, err
	}
	defer rows.Close()
	var out []logLine
	for rows.Next() {
		var n int
		var l logLine
		if err := rows.Scan(&n, &l.id, &l.run, &l.at); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// findInLogs finds the first log line that names the ID asked for, and the
// request it was logged for: the one known by an ID that is in the lines
// logged with it. f is nil when there is none.
func (e *Engine) findInLogs(ctx context.Context, t *tableSet, req TraceRequest) (line *logLine, f *found, err error) {
	at, err := req.check()
	if err != nil {
		return nil, nil, err
	}
	var from, to time.Time
	if !at.IsZero() {
		from, to = at.Add(-traceLogWindow), at.Add(traceLogWindow)
	}
	named, err := e.namingLines(ctx, t, logIDs([]string{req.ID}), from, to)
	if err != nil {
		return nil, nil, err
	}
	if len(named) == 0 {
		return nil, nil, ErrNotFound
	}
	// The line whose own request it is, before one that mentions it.
	line = &named[0]
	for i := range named {
		if named[i].run == named[i].id {
			line = &named[i]
			break
		}
	}

	// Everything in the lines that could be an ID.
	from, to = line.at.Add(-traceLogWindow), line.at.Add(traceLogWindow)
	where, args := "contains(message, ?)", []any{line.id}
	if len(line.id) < traceLogMin {
		where = "request_id = ?"
	}
	if followable(line.run) && line.run != line.id {
		where, args = where+" OR request_id = ?", append(args, line.run)
	}
	rows, err := e.db.QueryContext(ctx, fmt.Sprintf(`SELECT id
FROM (SELECT time, unnest(regexp_extract_all(left(message, 20000), '[A-Za-z0-9_-]{%d,128}={0,2}')) AS id
      FROM %s
      WHERE time BETWEEN %s AND %s AND (%s))
WHERE regexp_matches(id, '[0-9]')
GROUP BY id
ORDER BY min(time), id
LIMIT %d`, traceLogMin, t.name, tsLiteral(from), tsLiteral(to), where, traceLogTokens), args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	f, err = e.requestWith(ctx, ids, line.at)
	return line, f, err
}

// requestWith finds the request within traceLogWindow of at that has one of
// ids, the nearest in time; nil when there is none.
func (e *Engine) requestWith(ctx context.Context, ids []string, at time.Time) (*found, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	// S3 last: its requests in an application's log are those it made.
	tables := e.requestTables()
	slices.SortStableFunc(tables, func(a, b *tableSet) int {
		s3 := func(t *tableSet) int {
			if t.format == logformat.S3 {
				return 1
			}
			return 0
		}
		return s3(a) - s3(b)
	})
	xray := allXRayIDs(strings.Join(ids, " "))
	list := strings.Join(ids, " ") // none has a space in it
	for _, t := range tables {
		tr := t.format.Trace
		if tr.ID == "" {
			continue
		}
		id := "CAST(" + tr.ID + " AS VARCHAR)"
		var or []string
		var args []any
		for i, c := range append([]string{id}, tr.Also...) {
			if i > 0 || !tr.XRay {
				or, args = append(or, c+" IN (SELECT unnest(string_split(?, ' ')))"), append(args, list)
			}
			for _, x := range xray {
				or, args = append(or, "contains(lower("+c+"), ?)"), append(args, x)
			}
		}
		if len(or) == 0 {
			continue
		}
		args = append(args, at.UnixMilli())
		f := &found{t: t}
		err := e.db.QueryRowContext(ctx, fmt.Sprintf("SELECT %s, CAST(%s AS VARCHAR), time FROM %s WHERE time BETWEEN %s AND %s AND (%s) ORDER BY abs(epoch_ms(time) - ?), time LIMIT 1",
			id, tr.Client, t.name, tsLiteral(at.Add(-traceLogWindow)), tsLiteral(at.Add(traceLogWindow)), strings.Join(or, " OR ")), args...).Scan(&f.id, &f.client, &f.at)
		switch {
		case err == nil:
			return f, nil
		case ctx.Err() != nil:
			return nil, ErrCancelled
		case !errors.Is(err, sql.ErrNoRows):
			return nil, err
		}
	}
	return nil, nil
}

// logsOnly is the trace of log lines no request is known for.
func (e *Engine) logsOnly(ctx context.Context, t *tableSet, line *logLine, addr string, started time.Time) (*Trace, error) {
	out := &Trace{
		Table: t.name, Title: t.format.Title, ID: line.id, IDName: "request_id", XRayIDs: []string{},
		Client: addr, Time: FormatTime(line.at, "TIMESTAMP"), Related: []*TracePart{}, WindowSeconds: int(traceWindow / time.Second),
	}
	var err error
	if out.Logs, err = e.traceLogs(ctx, t, logIDs([]string{line.id, line.run}), line.at); err != nil {
		return nil, err
	}
	if addr != "" {
		e.whoIs(out)
		if out.Address, err = e.addressLogs(ctx, t, addr, "", line.at); err != nil {
			return nil, err
		}
	}
	out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return out, nil
}

// traceLogs finds what was logged for a request at at, known by ids.
func (e *Engine) traceLogs(ctx context.Context, t *tableSet, ids []string, at time.Time) (*TraceLogs, error) {
	out := &TraceLogs{Table: t.name, Title: t.format.Title, Looked: ids, IDs: []string{}, Runs: []LogRun{}, WindowSeconds: int(traceLogWindow / time.Second)}
	if ids == nil {
		out.Looked = []string{}
	}
	from, to := at.Add(-traceLogWindow), at.Add(traceLogWindow)
	named, err := e.namingLines(ctx, t, ids, from, to)
	if err != nil || len(named) == 0 {
		return out, err
	}
	var runs, alone []string // the lines' request IDs, and the IDs in lines without one
	for _, l := range named {
		if !slices.Contains(out.IDs, l.id) {
			out.IDs = append(out.IDs, l.id)
		}
		if followable(l.run) {
			if !slices.Contains(runs, l.run) && len(runs) < traceLogRuns {
				runs = append(runs, l.run)
			}
		} else if !slices.Contains(alone, l.id) {
			alone = append(alone, l.id)
		}
	}
	if len(runs) > 0 {
		if out.Runs, err = e.lambdaRuns(ctx, t, runs, from, to); err != nil {
			return nil, err
		}
	}

	var or []string
	if len(runs) > 0 {
		var in []string
		for _, r := range runs {
			in = append(in, alb.SQLString(r))
		}
		or = append(or, "request_id IN ("+strings.Join(in, ", ")+")")
	}
	for _, id := range alone {
		if len(id) < traceLogMin {
			or = append(or, "request_id = "+alb.SQLString(id))
		} else {
			or = append(or, "contains(message, "+alb.SQLString(id)+")")
		}
	}
	// A copy of a function handles one request at a time, so what it wrote
	// without an ID while it ran is this request's.
	for _, r := range out.Runs {
		or = append(or, fmt.Sprintf("(request_id IS NULL AND log_group = %s AND log_stream = %s\n         AND time BETWEEN %s AND %s)",
			alb.SQLString(r.group), alb.SQLString(r.stream), tsLiteral(r.first), tsLiteral(r.last)))
	}
	q := fmt.Sprintf(`SELECT time, coalesce(function_name, log_group) AS log, level, message, request_id, log_group, log_stream
FROM %s
WHERE time BETWEEN %s AND %s
  AND (%s)
ORDER BY time, log_group, log_stream, event_id
LIMIT %d`, t.name, tsLiteral(from), tsLiteral(to), strings.Join(or, "\n    OR "), traceLogLines)
	res, err := e.Query(ctx, q, traceLogLines, "")
	if err != nil {
		return nil, err
	}
	out.Lines = &TracePart{Table: t.name, Title: t.format.Title, SQL: q + ";", Result: res}
	return out, nil
}

// lambdaRuns are the Lambda invocations with one of the request IDs ids,
// each attempt of one tried again its own.
func (e *Engine) lambdaRuns(ctx context.Context, t *tableSet, ids []string, from, to time.Time) ([]LogRun, error) {
	var args []any
	for _, id := range ids {
		args = append(args, id)
	}
	q := fmt.Sprintf(`WITH l AS (
  SELECT *, count(*) FILTER (WHERE platform_event IN ('START', 'platform.start'))
              OVER (PARTITION BY request_id, log_group, log_stream ORDER BY time, event_id) AS attempt
  FROM %s
  WHERE time BETWEEN %s AND %s AND request_id IN (%s)
)
SELECT request_id, coalesce(any_value(function_name), log_group, ''), coalesce(log_group, ''), coalesce(log_stream, ''), min(time), max(time),
       CAST(max(duration_ms) AS DOUBLE), CAST(max(init_duration_ms) AS DOUBLE), CAST(max(max_memory_used_mb) AS DOUBLE), CAST(max(memory_size_mb) AS DOUBLE),
       bool_or(%s), bool_or(%s), count(*) FILTER (WHERE %s = 'error')
FROM l
GROUP BY request_id, log_group, log_stream, attempt
HAVING count(platform_event) > 0
ORDER BY 5, 1
LIMIT %d`, t.name, tsLiteral(from), tsLiteral(to), strings.TrimSuffix(strings.Repeat("?, ", len(ids)), ", "), cwTimeout, cwCrash, cwKind, traceLogRuns)
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogRun{}
	for rows.Next() {
		var r LogRun
		if err := rows.Scan(&r.RequestID, &r.Function, &r.group, &r.stream, &r.first, &r.last,
			&r.DurationMS, &r.ColdMS, &r.MemoryMB, &r.MemorySize, &r.TimedOut, &r.Crashed, &r.Errors); err != nil {
			return nil, err
		}
		r.Began = FormatTime(r.first, "TIMESTAMP")
		out = append(out, r)
	}
	return out, rows.Err()
}
