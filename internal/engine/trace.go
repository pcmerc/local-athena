package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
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
	// Request is the request itself, every column.
	Request *TracePart `json:"request"`
	// Related are the rows with the same ID, per table: the request in each
	// load balancer it passed (by X-Ray root) and the WAF's decision on it.
	Related []*TracePart `json:"related"`
	// Nearby is the same client's requests just before and after it.
	Nearby        *TracePart `json:"nearby"`
	WindowSeconds int        `json:"window_seconds"`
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

// usableID is an ID worth matching on: ALB writes "-" when there is none.
func usableID(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && s != "-"
}

// idMatch is the condition for rows of t carrying the request id or one of
// the X-Ray ids; "" when t has no IDs or there is nothing to match. val
// puts a value in the SQL: a placeholder for what the user typed, a quoted
// literal for values from the logs (shown in Open in SQL).
func idMatch(t *tableSet, id string, xray []string, val func(string) string) string {
	tr := t.format.Trace
	if tr == nil || tr.ID == "" {
		return ""
	}
	col := "CAST(" + tr.ID + " AS VARCHAR)"
	var or []string
	if usableID(id) {
		or = append(or, col+" = "+val(id))
	}
	for _, x := range xray {
		if tr.XRay {
			// A load balancer behind another logs the caller's root with
			// its own Self ID: contains finds every hop.
			or = append(or, "contains(lower("+col+"), "+val(x)+")")
		} else {
			or = append(or, "lower("+col+") = "+val(x))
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

// findRequest finds the row req names: the first in time that matches.
func (e *Engine) findRequest(ctx context.Context, req TraceRequest) (*found, error) {
	req.ID = strings.TrimSpace(req.ID)
	req.Client = strings.TrimSpace(req.Client)
	if len(req.ID) > traceMaxID || len(req.Client) > 256 || len(req.Table) > 256 {
		return nil, errors.New("that ID is too long to be one")
	}
	for _, v := range []struct{ what, s string }{{"ID", req.ID}, {"client", req.Client}, {"table", req.Table}, {"time", req.Time}} {
		if err := checkText(v.what, v.s); err != nil {
			return nil, err
		}
	}
	var at time.Time
	if req.Time != "" {
		t, err := parseDashTime(req.Time)
		if err != nil {
			return nil, err
		}
		at = t
	}
	if !usableID(req.ID) && (at.IsZero() || req.Client == "") {
		return nil, errors.New("give a trace or request ID, or a time and a client")
	}

	// Tables of requests, those the dashboard charts first: a root found in
	// both an ALB and a WAF log is the ALB's request.
	var tables, rest []*tableSet
	var names []string
	for _, t := range e.tablesNow() {
		if t.format.Trace == nil {
			continue
		}
		names = append(names, t.name)
		if req.Table != "" && !strings.EqualFold(req.Table, t.name) {
			continue
		}
		if t.format.Dash != nil {
			tables = append(tables, t)
		} else {
			rest = append(rest, t)
		}
	}
	tables = append(tables, rest...)
	if len(tables) == 0 {
		if req.Table != "" {
			return nil, fmt.Errorf("%q has no requests to trace: use one of %s", req.Table, strings.Join(names, ", "))
		}
		return nil, errors.New("these logs have no requests to trace (" + logformat.HTTPLogs + " or WAF logs)")
	}

	reqXRay := xrayIDs(req.ID)
	for _, t := range tables {
		tr := t.format.Trace
		// What the user sent goes in as query parameters, never as SQL.
		var args []any
		param := func(v string) string { args = append(args, v); return "?" }
		var conds []string
		if usableID(req.ID) {
			c := idMatch(t, req.ID, reqXRay, param)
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

// Trace finds one request and the rows about it in every table.
func (e *Engine) Trace(ctx context.Context, req TraceRequest) (*Trace, error) {
	started := time.Now()
	f, err := e.findRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	anchor, aID, aClient, aTime := f.t, f.id, f.client, f.at
	tr := anchor.format.Trace
	out := &Trace{
		Table: anchor.name, Title: anchor.format.Title, ID: aID.String, IDName: tr.IDName,
		Client: aClient.String, Time: FormatTime(aTime, "TIMESTAMP"),
		Related: []*TracePart{}, WindowSeconds: int(traceWindow / time.Second),
	}
	if e.opts.GeoIP != nil && out.Client != "" {
		g := e.opts.GeoIP.Lookup(out.Client)
		out.ClientGeo = &g
	}
	if r := e.opts.IPRanges; r != nil && out.Client != "" {
		out.ClientCloud, out.ClientCrawler = r.Cloud(out.Client), r.Crawler(out.Client)
		out.ClientBad, out.ClientTor = r.Bad(out.Client), r.Tor(out.Client)
		if tr.UserAgent != "" && r.HasCrawlers() {
			var ua sql.NullString
			q := fmt.Sprintf("SELECT CAST(%s AS VARCHAR) FROM %s WHERE %s LIMIT 1", tr.UserAgent, anchor.name, strings.Join(f.pin(), " AND "))
			if err := e.db.QueryRowContext(ctx, q).Scan(&ua); err == nil {
				out.FakeBot = r.Fake(ua.String, out.Client)
			}
		}
	}
	out.XRayIDs = xrayIDs(out.ID)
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
	if out.Curl, err = e.curlFor(ctx, f, nil); err != nil {
		return nil, err
	}

	// The same ID everywhere it was logged.
	for _, t := range e.tablesNow() {
		if t.format.Trace == nil {
			continue
		}
		c := idMatch(t, out.ID, out.XRayIDs, alb.SQLString)
		if c == "" {
			continue
		}
		p, err := run(t, fmt.Sprintf("SELECT %s\nFROM %s\nWHERE %s\nORDER BY time\nLIMIT %d", t.format.Trace.Summary, t.name, c, traceRelated), traceRelated)
		if err != nil {
			return nil, err
		}
		if len(p.Result.Rows) > 0 {
			out.Related = append(out.Related, p)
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
