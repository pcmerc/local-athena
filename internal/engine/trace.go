package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/redact"
)

// TraceRequest picks one request to trace: by its ID (an ALB trace ID, a
// CloudFront or S3 request ID, a WAF request ID), or by its time and
// client, for logs without IDs. Table "" searches every table.
type TraceRequest struct {
	Table  string `json:"table"`
	ID     string `json:"id"`
	Time   string `json:"time"`
	Client string `json:"client"`
}

// check trims the request and says what is wrong with it, and reads its time.
func (r *TraceRequest) check() (at time.Time, err error) {
	r.ID, r.Client = strings.TrimSpace(r.ID), strings.TrimSpace(r.Client)
	if len(r.ID) > traceMaxID || len(r.Client) > 256 || len(r.Table) > 256 {
		return at, errors.New("that ID is too long to be one")
	}
	for _, v := range []struct{ what, s string }{{"ID", r.ID}, {"client", r.Client}, {"table", r.Table}, {"time", r.Time}} {
		if err := checkText(v.what, v.s); err != nil {
			return at, err
		}
	}
	if r.Time != "" {
		if at, err = ParseTime(r.Time); err != nil {
			return at, err
		}
	}
	if !usableID(r.ID) && (at.IsZero() || r.Client == "") {
		return at, errors.New("give a trace or request ID, or a time and a client")
	}
	return at, nil
}

// TracePart is one table's rows in a trace.
type TracePart struct {
	Table  string  `json:"table"`
	Title  string  `json:"title"` // the kind of log, for people
	SQL    string  `json:"sql"`
	Result *Result `json:"result"`
}

// Trace is one request and what the logs say around it.
type Trace struct {
	Table   string   `json:"table"` // where the request was found
	Title   string   `json:"title"`
	ID      string   `json:"id"` // its ID, "" if its log has none
	IDName  string   `json:"id_name"`
	XRayIDs []string `json:"xray_ids"` // the X-Ray IDs in it (Root, Self)
	Client  string   `json:"client"`
	// ClientGeo is what the GeoIP database knows of the client, if there is one.
	ClientGeo *geoip.Info `json:"client_geo,omitempty"`
	// ClientCloud and ClientCrawler: whose cloud the client is in, and the
	// company whose crawlers use its address, by the downloaded lists.
	// FakeBot: the crawler the request says it is, when the address isn't
	// that company's.
	ClientCloud   string `json:"client_cloud,omitempty"`
	ClientCrawler string `json:"client_crawler,omitempty"`
	FakeBot       string `json:"fake_bot,omitempty"`
	// ClientBad: the known-bad lists the client's address is on; ClientTor:
	// it is a Tor exit.
	ClientBad string `json:"client_bad,omitempty"`
	ClientTor bool   `json:"client_tor,omitempty"`
	Time      string `json:"time"` // as the result rows show it
	// Request is the request itself, every column. nil when only log lines
	// have the ID asked for, and no request is known by any ID in them:
	// then Logs is all there is; or when the trace began at a log line (Line)
	// whose address sent no request near it, and there is only Address.
	Request *TracePart `json:"request"`
	// Related are the rows with the same ID, per table: the request in each
	// load balancer it passed (by X-Ray root) and the WAF's decision on it.
	Related []*TracePart `json:"related"`
	// Nearby is the same client's requests just before and after it.
	Nearby        *TracePart `json:"nearby"`
	WindowSeconds int        `json:"window_seconds"`
	// Logs is what the applications behind it logged about it, in
	// CloudWatch Logs; nil when there are no such logs here.
	Logs *TraceLogs `json:"logs"`
	// Address is what they logged about its client's address around it, and
	// whom they name there; nil when no line names the address.
	Address *AddressLogs `json:"address,omitempty"`
	// Line is the log line the request was found from, if it was.
	Line *TraceLine `json:"line,omitempty"`
	// Curl repeats the request with curl, where its log says how (nil if not).
	Curl      *Curl   `json:"curl,omitempty"`
	ElapsedMS float64 `json:"elapsed_ms"`
}

// ErrNotFound means no request matched a trace request.
var ErrNotFound = errors.New("no request found")

const (
	traceWindow  = 5 * time.Minute
	traceMaxID   = 1024
	traceRelated = 200
	traceNearby  = 500
)

// An X-Ray trace ID, as ALB writes it in X-Amzn-Trace-Id (Root=, Self=) and
// WAF as the request ID of a request through a load balancer.
var (
	xrayID   = regexp.MustCompile(`1-[0-9a-fA-F]{8}-[0-9a-fA-F]{24}`)
	xrayRoot = regexp.MustCompile(`(?i)Root=(1-[0-9a-f]{8}-[0-9a-f]{24})`)
)

// xrayIDs returns the X-Ray IDs in s, the root first, at most 8.
func xrayIDs(s string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(id string) {
		id = strings.ToLower(id)
		if !seen[id] && len(out) < 8 {
			seen[id] = true
			out = append(out, id)
		}
	}
	if m := xrayRoot.FindStringSubmatch(s); m != nil {
		add(m[1])
	}
	for _, id := range xrayID.FindAllString(s, -1) {
		add(id)
	}
	return out
}

// otelID is a trace ID as OpenTelemetry and W3C's traceparent write it: an
// X-Ray one's hex digits alone, when X-Ray made it.
var otelID = regexp.MustCompile(`\b[0-9a-f]{32}\b`)

// allXRayIDs is xrayIDs, with those in s that OpenTelemetry wrote.
func allXRayIDs(s string) []string {
	out := xrayIDs(s)
	for _, id := range otelID.FindAllString(s, 16) {
		if x := "1-" + id[:8] + "-" + id[8:]; !slices.Contains(out, x) && len(out) < 16 {
			out = append(out, x)
		}
	}
	return out
}

// usableID is an ID worth matching on: ALB writes "-" when there is none.
func usableID(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && s != "-"
}

// idMatch is the condition for rows of t carrying one of the request ids or
// of the X-Ray ids; "" when t has no IDs or there is nothing to match. val
// puts a value in the SQL: a placeholder for what the user typed, a quoted
// literal for values from the logs (shown in Open in SQL).
func idMatch(t *tableSet, ids, xray []string, val func(string) string) string {
	tr := t.format.Trace
	if tr == nil || tr.ID == "" {
		return ""
	}
	col := "CAST(" + tr.ID + " AS VARCHAR)"
	var or []string
	for _, id := range ids {
		if !usableID(id) {
			continue
		}
		or = append(or, col+" = "+val(id))
		for _, c := range tr.Also {
			or = append(or, c+" = "+val(id))
		}
	}
	for _, x := range xray {
		if tr.XRay {
			// A load balancer behind another logs the caller's root with
			// its own Self ID: contains finds every hop.
			or = append(or, "contains(lower("+col+"), "+val(x)+")")
		} else {
			or = append(or, "lower("+col+") = "+val(x))
		}
		for _, c := range tr.Also {
			or = append(or, "contains(lower("+c+"), "+val(x)+")")
		}
	}
	if len(or) == 0 {
		return ""
	}
	return "(" + strings.Join(or, " OR ") + ")"
}

// found is the row a trace request picks: its table, ID, client and time.
type found struct {
	t      *tableSet
	id     sql.NullString
	client sql.NullString
	at     time.Time
}

// requestTables are the tables of requests, those the dashboard charts
// first: a root found in both an ALB and a WAF log is the ALB's request.
func (e *Engine) requestTables() []*tableSet {
	var tables, rest []*tableSet
	for _, t := range e.tablesNow() {
		switch {
		case t.format.Trace == nil:
		case t.format.Dash != nil:
			tables = append(tables, t)
		default:
			rest = append(rest, t)
		}
	}
	return append(tables, rest...)
}

// findRequest finds the row req names: the first in time that matches.
func (e *Engine) findRequest(ctx context.Context, req TraceRequest) (*found, error) {
	at, err := req.check()
	if err != nil {
		return nil, err
	}
	all := e.requestTables()
	var tables []*tableSet
	var names []string
	for _, t := range all {
		names = append(names, t.name)
		if req.Table == "" || strings.EqualFold(req.Table, t.name) {
			tables = append(tables, t)
		}
	}
	if len(tables) == 0 {
		if req.Table != "" {
			return nil, fmt.Errorf("%q has no requests to trace: use one of %s", req.Table, strings.Join(names, ", "))
		}
		return nil, errors.New("these logs have no requests to trace (" + logformat.HTTPLogs + " or WAF logs)")
	}

	reqXRay := allXRayIDs(req.ID)
	for _, t := range tables {
		tr := t.format.Trace
		// What the user sent goes in as query parameters, never as SQL.
		var args []any
		param := func(v string) string { args = append(args, v); return "?" }
		var conds []string
		if usableID(req.ID) {
			c := idMatch(t, []string{req.ID}, reqXRay, param)
			if c == "" {
				continue // a table without IDs cannot hold this one
			}
			conds = append(conds, c)
		}
		if !at.IsZero() {
			conds = append(conds, "time = CAST("+param(at.UTC().Format(dashTimeLayout))+" AS TIMESTAMP)")
		}
		if req.Client != "" {
			client := req.Client
			// A redacted link's client: its label, turned back here.
			if e.opts.Redactor != nil && !at.IsZero() && strings.HasPrefix(client, "client-") && redact.LabelRe.MatchString(client) {
				v, err := e.findLabel(ctx, t.name, tr.Client, redact.Client, client, at, at.Add(time.Microsecond))
				if err != nil {
					return nil, err
				}
				if v == "" {
					continue
				}
				client = v
			}
			conds = append(conds, "CAST("+tr.Client+" AS VARCHAR) = "+param(client))
		}
		id, order := "NULL", "time"
		if tr.ID != "" {
			id = "CAST(" + tr.ID + " AS VARCHAR)"
			order = "(" + id + " = " + param(req.ID) + ") DESC, time"
		}
		// The row with exactly this ID, else the first in time sharing its
		// X-Ray root (the first load balancer it passed).
		q := fmt.Sprintf("SELECT %s, CAST(%s AS VARCHAR), time FROM %s WHERE %s AND time IS NOT NULL ORDER BY %s LIMIT 1",
			id, tr.Client, t.name, strings.Join(conds, " AND "), order)
		f := &found{t: t}
		err := e.db.QueryRowContext(ctx, q, args...).Scan(&f.id, &f.client, &f.at)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ErrCancelled
			}
			return nil, err
		}
		return f, nil
	}
	return nil, ErrNotFound
}

// pin is the conditions that pick out the row f found.
func (f *found) pin() []string {
	tr := f.t.format.Trace
	pin := []string{"time = " + tsLiteral(f.at)}
	if f.client.Valid {
		pin = append(pin, "CAST("+tr.Client+" AS VARCHAR) = "+alb.SQLString(f.client.String))
	}
	if tr.ID != "" && f.id.Valid {
		pin = append(pin, "CAST("+tr.ID+" AS VARCHAR) = "+alb.SQLString(f.id.String))
	}
	return pin
}

// otherIDs are the IDs in t's Also columns, of the rows where holds: the
// first few rows' only.
func (e *Engine) otherIDs(ctx context.Context, t *tableSet, where string) ([]string, error) {
	if len(t.format.Trace.Also) == 0 {
		return nil, nil
	}
	rows, err := e.db.QueryContext(ctx, fmt.Sprintf("SELECT DISTINCT unnest([%s]) FROM (SELECT * FROM %s WHERE %s ORDER BY time LIMIT 5) ORDER BY 1",
		strings.Join(t.format.Trace.Also, ", "), t.name, where))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id sql.NullString
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if usableID(id.String) {
			out = append(out, id.String)
		}
	}
	return out, rows.Err()
}

// Trace finds one request and the rows about it in every table, and what
// was logged while it was handled. An ID only log lines have, as a Lambda
// invocation's, finds those, and the request they were for.
//
// For a line of an application's log that has no ID, its time and the
// address in it (Time and Client, with Table that log's) find the nearest
// request the address sent.
func (e *Engine) Trace(ctx context.Context, req TraceRequest) (*Trace, error) {
	t, err := e.trace(ctx, req, nil)
	if err == nil && t.Address != nil {
		t.Address.Says = t.says()
	}
	return t, err
}

// RedactedTrace is Trace as a copy to share: every value redacted by its
// column's name, as in a redacted CSV, and no SQL, which has them in it.
func (e *Engine) RedactedTrace(ctx context.Context, req TraceRequest) (*Trace, error) {
	rd := e.opts.Redactor
	if rd == nil {
		return nil, ErrNoRedact
	}
	t, err := e.trace(ctx, req, rd)
	if err != nil {
		return nil, err
	}
	redactTrace(rd, t)
	if t.Address != nil {
		t.Address.Says = t.says() // in labels
	}
	return t, nil
}

// trace is Trace; with rd, its curl command is a redacted one.
func (e *Engine) trace(ctx context.Context, req TraceRequest, rd *redact.Redactor) (*Trace, error) {
	started := time.Now()
	if _, err := req.check(); err != nil {
		return nil, err
	}
	logs := e.logTable()
	inLogs := logs != nil && strings.EqualFold(req.Table, logs.name) // asked for a log line's
	var f *found
	var line *logLine
	var from *TraceLine // the line a trace by time and address began at
	err := ErrNotFound
	if !inLogs {
		f, err = e.findRequest(ctx, req)
	} else if !usableID(req.ID) {
		var at time.Time
		var addr string
		if from, at, addr, f, err = e.findByLine(ctx, logs, req); err == nil && f == nil {
			return e.lineOnly(ctx, logs, from, at, addr, started)
		}
	}
	if logs != nil && usableID(req.ID) && (inLogs || req.Table == "") &&
		(errors.Is(err, ErrNotFound) || err != nil && len(e.requestTables()) == 0) {
		line, f, err = e.findInLogs(ctx, logs, req)
		addr := ""
		if inLogs && f == nil && (err == nil || errors.Is(err, ErrNotFound)) {
			// An ID of the application's own, which no other log has: then
			// the line's address, if it gives one.
			x, at, a, near, lerr := e.findByLine(ctx, logs, req)
			switch {
			case lerr == nil && near != nil:
				from, f, err = x, near, nil
			case lerr == nil && err != nil:
				return e.lineOnly(ctx, logs, x, at, a, started)
			case lerr == nil:
				addr = a
			case !errors.Is(lerr, ErrNotFound):
				return nil, lerr
			}
		}
		if err == nil && f == nil {
			return e.logsOnly(ctx, logs, line, addr, started)
		}
	}
	if err != nil {
		return nil, err
	}
	anchor, aID, aClient, aTime := f.t, f.id, f.client, f.at
	tr := anchor.format.Trace
	out := &Trace{
		Table: anchor.name, Title: anchor.format.Title, ID: aID.String, IDName: tr.IDName,
		Client: aClient.String, Time: FormatTime(aTime, "TIMESTAMP"),
		Related: []*TracePart{}, WindowSeconds: int(traceWindow / time.Second), Line: from,
	}
	e.whoIs(out)
	agent := ""
	if r := e.ranges(); out.Client != "" && (logs != nil || r != nil && r.HasCrawlers()) {
		agent = e.agentOf(ctx, f)
		if r != nil && r.HasCrawlers() && tr.UserAgent != "" {
			out.FakeBot = r.Fake(agent, out.Client)
		}
	}
	// Its other IDs are as good to find it by.
	ids := []string{out.ID}
	also, err := e.otherIDs(ctx, anchor, strings.Join(f.pin(), " AND "))
	if err != nil {
		return nil, err
	}
	for _, id := range also {
		if len(xrayIDs(id)) == 0 {
			ids = append(ids, id)
		}
	}
	out.XRayIDs = xrayIDs(strings.Join(append([]string{out.ID}, also...), " "))
	if out.XRayIDs == nil {
		out.XRayIDs = []string{}
	}
	if anchor.format.Trace.ID == "" {
		out.IDName = ""
	}

	run := func(t *tableSet, q string, limit int) (*TracePart, error) {
		res, err := e.Query(ctx, q, limit, "")
		if err != nil {
			return nil, err
		}
		return &TracePart{Table: t.name, Title: t.format.Title, SQL: q + ";", Result: res}, nil
	}

	// The row itself, pinned by time, client and ID.
	p, err := run(anchor, fmt.Sprintf("SELECT *\nFROM %s\nWHERE %s\nLIMIT 1", anchor.name, strings.Join(f.pin(), "\n  AND ")), 1)
	if err != nil {
		return nil, err
	}
	out.Request = p
	if out.Curl, err = e.curlFor(ctx, f, rd); err != nil && !errors.Is(err, ErrHidden) {
		return nil, err
	}

	// The same ID everywhere it was logged.
	for _, t := range e.tablesNow() {
		if t.format.Trace == nil {
			continue
		}
		c := idMatch(t, ids, out.XRayIDs, alb.SQLString)
		if c == "" {
			continue
		}
		p, err := run(t, fmt.Sprintf("SELECT %s\nFROM %s\nWHERE %s\nORDER BY time\nLIMIT %d", t.format.Trace.Summary, t.name, c, traceRelated), traceRelated)
		if err != nil {
			return nil, err
		}
		if len(p.Result.Rows) == 0 {
			continue
		}
		out.Related = append(out.Related, p)
		if t != anchor {
			// The WAF's own trace leads to the API's request, and that to the
			// function's.
			more, err := e.otherIDs(ctx, t, c)
			if err != nil {
				return nil, err
			}
			also = append(also, more...)
		}
	}
	if logs != nil {
		look := append([]string{out.ID}, also...)
		if line != nil {
			look = append(look, line.id, line.run)
		}
		if out.Logs, err = e.traceLogs(ctx, logs, logIDs(look), aTime); err != nil {
			return nil, err
		}
		if addr, ok := loggedAddr(out.Client); ok {
			if out.Address, err = e.addressLogs(ctx, logs, addr, agent, aTime); err != nil {
				return nil, err
			}
		}
	}

	// The client's requests around it.
	if aClient.Valid && aClient.String != "" {
		q := fmt.Sprintf("SELECT %s\nFROM %s\nWHERE CAST(%s AS VARCHAR) = %s\n  AND time BETWEEN %s AND %s\nORDER BY time\nLIMIT %d",
			tr.Summary, anchor.name, tr.Client, alb.SQLString(aClient.String),
			tsLiteral(aTime.Add(-traceWindow)), tsLiteral(aTime.Add(traceWindow)), traceNearby)
		p, err := run(anchor, q, traceNearby)
		if err != nil {
			return nil, err
		}
		out.Nearby = p
	}
	out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return out, nil
}
