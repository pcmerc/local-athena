package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/redact"
)

// ClientRequest asks about one address: every row of every log that names
// it, From and To narrowing them ("" for all of the logs).
type ClientRequest struct {
	Client string `json:"client"`
	From   string `json:"from"`
	To     string `json:"to"`
	// Owner: whoever asks may know which label an address has.
	Owner bool `json:"-"`
}

// ClientCount is a value and how many of the client's rows have it.
type ClientCount struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

// ClientSource is one log's rows about the client.
type ClientSource struct {
	Table string `json:"table"`
	Title string `json:"title"`
	// Rows are how many name it; findings count once each, however often
	// they were updated.
	Rows  int64  `json:"rows"`
	First string `json:"first"`
	Last  string `json:"last"`
	// As: for logs with more than one address column, how many rows have
	// it in each (srcaddr, dstaddr).
	As []ClientCount `json:"as,omitempty"`
	// Counts are its rows in each of the timeline's buckets.
	Counts []int64 `json:"counts"`
	// For HTTP logs, the mix of its requests: by status, the paths it asked
	// for most and its user agents.
	Statuses []ClientCount `json:"statuses,omitempty"`
	Paths    []ClientCount `json:"paths,omitempty"`
	Agents   []ClientCount `json:"agents,omitempty"`
	// Recent are its newest rows, newest first.
	Recent *TracePart `json:"recent"`
	// Traceable: its rows open in the trace view, by time and client; those
	// of an application's log as the nearest request of the client.
	Traceable bool `json:"traceable"`
}

// ClientView is everything the logs say about one address.
type ClientView struct {
	Client string `json:"client"`
	// What the address is, from the offline databases.
	Geo     *geoip.Info `json:"geo,omitempty"`
	Cloud   string      `json:"cloud,omitempty"`
	Crawler string      `json:"crawler,omitempty"`
	Bad     string      `json:"bad,omitempty"`
	Tor     bool        `json:"tor,omitempty"`
	// Allowlisted is the line of the --allowlist entry that covers it, 0
	// for none; AllowSome: the entry covers only some of its requests (by
	// path or user agent).
	Allowlisted int  `json:"allowlisted,omitempty"`
	AllowSome   bool `json:"allow_some,omitempty"`
	// The timeline: from First to Last, BucketSeconds a bucket, each
	// source's Counts one per bucket from Buckets[0].
	First         string   `json:"first,omitempty"`
	Last          string   `json:"last,omitempty"`
	BucketSeconds int      `json:"bucket_seconds"`
	Buckets       []string `json:"buckets"`
	// Sources are the logs that name it, the findings first and then the
	// most rows; Searched,
	// every log looked in.
	Sources []ClientSource `json:"sources"`
	// Users are those the applications' logs name at it, the last seen
	// first, and MoreUsers how many more there are.
	Users     []LogUser `json:"users,omitempty"`
	MoreUsers int64     `json:"more_users,omitempty"`
	// Findings: what GuardDuty and Security Hub found with it.
	Findings []*ClientFindings `json:"findings,omitempty"`
	// Prints are its TLS fingerprints and who else has them, by table.
	Prints    []ClientPrint `json:"fingerprints,omitempty"`
	Searched  []string      `json:"searched"`
	ElapsedMS float64       `json:"elapsed_ms"`
}

const (
	clientRecent  = 50
	clientTop     = 10
	clientAgents  = 5
	clientBuckets = 120
)

// parseClient reads the address asked about: plain, in brackets or with a
// port; a redacted link's label is turned back into one in ClientView.
func parseClient(s string) (string, bool) {
	a, ok := geoip.ParseIP(s)
	if !ok {
		return "", false
	}
	return a.WithZone("").String(), true
}

// clientMatch is the condition for rows of a format that name addr. val
// puts a value in the SQL: a placeholder for the queries run here, a
// literal for those shown (Open in SQL). addr is a canonical address, so
// either is safe.
func clientMatch(p *logformat.Peers, addr string, val func(string) string) string {
	var or []string
	v6 := strings.Contains(addr, ":")
	for _, c := range p.Columns {
		col := "CAST(" + c + " AS VARCHAR)"
		if v6 {
			col = "lower(" + col + ")"
		}
		or = append(or, col+" = "+val(addr))
	}
	for _, l := range p.Lists {
		or = append(or, "coalesce(list_contains("+l+", "+val(addr)+"), false)")
	}
	if p.Text != "" {
		// The address as a word of its own: not 10.0.0.1 in 10.0.0.12.
		q := regexp.QuoteMeta(addr)
		text, re := p.Text, `(^|[^0-9.])`+q+`($|[^0-9.]|\.([^0-9]|$))`
		if strings.HasPrefix(addr, "ip-") {
			re = q
		}
		if v6 {
			text, re = "lower("+p.Text+")", `(?i)(^|[^0-9a-f:])`+q+`($|[^0-9a-f:])`
		}
		or = append(or, "(contains("+text+", "+val(addr)+") AND regexp_matches("+p.Text+", "+val(re)+"))")
	}
	return "(" + strings.Join(or, " OR ") + ")"
}

// clientBucket picks the bucket that keeps the timeline to about
// clientBuckets bars.
func clientBucket(span time.Duration) int {
	for _, b := range append(bucketSizes, 7*86400, 30*86400) {
		if span <= time.Duration(b)*clientBuckets*time.Second {
			return b
		}
	}
	return 30 * 86400
}

// ClientView finds every row of every log that names an address.
func (e *Engine) ClientView(ctx context.Context, req ClientRequest) (*ClientView, error) {
	started := time.Now()
	req.Client = strings.TrimSpace(req.Client)
	for _, v := range []struct{ what, s string }{{"client", req.Client}, {"time", req.From}, {"time", req.To}} {
		if len(v.s) > 256 {
			return nil, fmt.Errorf("the %s is too long", v.what)
		}
		if err := checkText(v.what, v.s); err != nil {
			return nil, err
		}
	}
	var from, to time.Time
	if req.From != "" || req.To != "" {
		var err error
		if from, err = ParseTime(req.From); err != nil {
			return nil, err
		}
		if to, err = ParseTime(req.To); err != nil {
			return nil, err
		}
		if !to.After(from) {
			return nil, errors.New("the range ends before it starts")
		}
	}
	type src struct {
		t *tableSet
		p *logformat.Peers
	}
	var tables []src
	for _, t := range e.tablesNow() {
		if p := t.format.Peers(); p != nil {
			tables = append(tables, src{t, p})
		}
	}
	if len(tables) == 0 {
		return nil, errors.New("these logs name no addresses")
	}
	addr, ok := parseClient(req.Client)
	if h := e.hide.Load(); h.Addresses() {
		switch {
		case redact.StoredRe.MatchString(req.Client):
			addr, ok = req.Client, true // what the logs have here
		case ok:
			masked := h.Value(hidepaths.Addr, "", addr)
			if masked != addr && !req.Owner {
				return nil, errors.New("the addresses in these logs are hidden (--hide-paths): give the label one reads as, such as ip-7f3a9c21b04d")
			}
			addr = masked
		}
	}
	if !ok && e.opts.Redactor != nil && redact.LabelRe.MatchString(req.Client) &&
		(strings.HasPrefix(req.Client, "client-") || strings.HasPrefix(req.Client, "ip-")) && !strings.ContainsAny(req.Client, ":/") {
		// A redacted link's address: its label, turned back here.
		role, lo, hi := redact.Client, minDashTime, maxDashTime
		if strings.HasPrefix(req.Client, "ip-") {
			role = redact.Addr
		}
		if !from.IsZero() {
			lo, hi = from, to
		}
	find:
		for _, s := range tables {
			cols := slices.Clone(s.p.Columns)
			for _, l := range s.p.Lists {
				cols = append(cols, eachIn(l))
			}
			for _, c := range cols {
				v, err := e.findLabel(ctx, s.t.name, c, role, req.Client, lo, hi)
				if err != nil {
					return nil, err
				}
				if a, good := parseClient(v); good {
					addr, ok = a, true
					break find
				}
			}
		}
		if !ok {
			return nil, fmt.Errorf("%w: no address in these logs has the label %s. A redacted link opens only on the computer it was made on, while its key is in the cache folder", ErrUnknownLabel, req.Client)
		}
	}
	if !ok {
		return nil, errors.New("give an IP address, such as 203.0.113.7 or 2001:db8::1")
	}

	out := &ClientView{Client: addr, Sources: []ClientSource{}, Buckets: []string{}, Searched: []string{}}
	if e.geoDB() != nil {
		g := e.geoDB().Lookup(addr)
		out.Geo = &g
	}
	if r := e.ranges(); r != nil {
		out.Cloud, out.Crawler, out.Bad, out.Tor = r.Cloud(addr), r.Crawler(addr), r.Bad(addr), r.Tor(addr)
	}
	if l, err := e.allowList(); err == nil && l != nil && !redact.StoredRe.MatchString(addr) {
		lk := e.allowLookup()
		if line := l.Covers(addr, lk); line > 0 {
			out.Allowlisted = line
			out.AllowSome = !strings.HasPrefix(l.Client(addr, lk), "*")
		}
	}

	fail := func(err error) error {
		if ctx.Err() != nil {
			return ErrCancelled
		}
		return err
	}
	// What was asked about goes in as query parameters, never as SQL.
	rangeCond := func(param func(string) string) string {
		if from.IsZero() {
			return ""
		}
		return " AND time >= CAST(" + param(from.Format(dashTimeLayout)) + " AS TIMESTAMP) AND time < CAST(" + param(to.Format(dashTimeLayout)) + " AS TIMESTAMP)"
	}
	type found struct {
		src
		rows        int64
		first, last time.Time
		as          []int64
	}
	var hits []*found
	for _, s := range tables {
		out.Searched = append(out.Searched, s.t.name)
		var args []any
		param := func(v string) string { args = append(args, v); return "?" }
		count := "count(*)"
		if s.p.Each != "" {
			count = "count(DISTINCT " + s.p.Each + ")"
		}
		cols := []string{count, "min(time)", "max(time)"}
		if ways := s.p.Ways(); len(ways) > 1 {
			for _, w := range ways {
				cols = append(cols, count+" FILTER (WHERE "+clientMatch(&w, addr, param)+")")
			}
		}
		where := clientMatch(s.p, addr, param) + rangeCond(param)
		q := fmt.Sprintf("SELECT %s FROM %s WHERE %s", strings.Join(cols, ", "), s.t.name, where)
		f := &found{src: s, as: make([]int64, len(cols)-3)}
		var first, last sql.NullTime
		dest := []any{&f.rows, &first, &last}
		for i := range f.as {
			dest = append(dest, &f.as[i])
		}
		if err := e.db.QueryRowContext(ctx, q, args...).Scan(dest...); err != nil {
			return nil, fail(err)
		}
		if f.rows == 0 {
			continue
		}
		f.first, f.last = first.Time.UTC(), last.Time.UTC()
		hits = append(hits, f)
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if a, b := hits[i].p.Each != "", hits[j].p.Each != ""; a != b {
			return a
		}
		return hits[i].rows > hits[j].rows
	})

	// One timeline for them all.
	var lo, hi time.Time
	for _, f := range hits {
		if lo.IsZero() || f.first.Before(lo) {
			lo = f.first
		}
		if f.last.After(hi) {
			hi = f.last
		}
	}
	nb := 0
	var b0 int64
	if len(hits) > 0 {
		out.BucketSeconds = clientBucket(hi.Sub(lo))
		step := int64(out.BucketSeconds)
		b0 = floorDiv(lo.Unix(), step)
		nb = int(floorDiv(hi.Unix(), step)-b0) + 1
		for i := 0; i < nb; i++ {
			out.Buckets = append(out.Buckets, time.Unix((b0+int64(i))*step, 0).UTC().Format(time.RFC3339))
		}
		out.First, out.Last = FormatTime(lo, "TIMESTAMP"), FormatTime(hi, "TIMESTAMP")
	}

	for _, f := range hits {
		t, p := f.t, f.p
		cs := ClientSource{Table: t.name, Title: t.format.Title, Rows: f.rows,
			First: FormatTime(f.first, "TIMESTAMP"), Last: FormatTime(f.last, "TIMESTAMP"),
			Counts: make([]int64, nb), Traceable: t.format.Trace != nil || p.Text != "" && len(e.requestTables()) > 0}
		for i, n := range f.as {
			if n > 0 {
				cs.As = append(cs.As, ClientCount{Value: p.Ways()[i].Name(), Count: n})
			}
		}
		// Later queries look only where its rows are: whole row groups
		// outside go unread.
		span := func(param func(string) string) string {
			return " AND time >= CAST(" + param(f.first.Format(dashTimeLayout)) + " AS TIMESTAMP) AND time <= CAST(" + param(f.last.Format(dashTimeLayout)) + " AS TIMESTAMP)"
		}
		var args []any
		param := func(v string) string { args = append(args, v); return "?" }
		where := clientMatch(p, addr, param) + span(param)
		q := fmt.Sprintf("SELECT floor(epoch(time) / %d)::BIGINT AS b, count(*) FROM %s WHERE %s GROUP BY b", out.BucketSeconds, t.name, where)
		rows, err := e.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fail(err)
		}
		for rows.Next() {
			var b, n int64
			if err := rows.Scan(&b, &n); err != nil {
				rows.Close()
				return nil, fail(err)
			}
			if i := b - b0; i >= 0 && i < int64(nb) {
				cs.Counts[i] += n
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, fail(err)
		}

		if d := t.format.Dash; d != nil {
			top := func(expr string, limit int) ([]ClientCount, error) {
				var args []any
				param := func(v string) string { args = append(args, v); return "?" }
				q := fmt.Sprintf("SELECT coalesce(CAST(%s AS VARCHAR), ''), count(*) AS n FROM %s WHERE %s GROUP BY 1 ORDER BY n DESC, 1 LIMIT %d",
					expr, t.name, clientMatch(p, addr, param)+span(param), limit)
				rows, err := e.db.QueryContext(ctx, q, args...)
				if err != nil {
					return nil, fail(err)
				}
				defer rows.Close()
				var out []ClientCount
				for rows.Next() {
					var c ClientCount
					if err := rows.Scan(&c.Value, &c.Count); err != nil {
						return nil, fail(err)
					}
					out = append(out, c)
				}
				return out, fail(rows.Err())
			}
			if cs.Statuses, err = top(d.Status, clientTop); err != nil {
				return nil, err
			}
			if d.Path != "" {
				if cs.Paths, err = top(d.Path, clientTop); err != nil {
					return nil, err
				}
			}
			if d.UserAgent != "" {
				if cs.Agents, err = top(d.UserAgent, clientAgents); err != nil {
					return nil, err
				}
			}
		}

		// Its newest rows, as SQL to open in the editor.
		lit := func(v string) string { return alb.SQLString(v) }
		newest := ""
		if p.Each != "" {
			newest = "\nQUALIFY row_number() OVER (PARTITION BY " + p.Each + " ORDER BY time DESC, events DESC) = 1"
		}
		rq := fmt.Sprintf("SELECT %s\nFROM %s\nWHERE %s\n  AND time >= %s AND time <= %s%s\nORDER BY time DESC\nLIMIT %d",
			p.Summary, t.name, clientMatch(p, addr, lit), tsLiteral(f.first), tsLiteral(f.last), newest, clientRecent)
		res, err := e.Query(ctx, rq, clientRecent, "")
		if err != nil {
			return nil, err
		}
		cs.Recent = &TracePart{Table: t.name, Title: t.format.Title, SQL: rq + ";", Result: res}
		out.Sources = append(out.Sources, cs)
		if p.Text != "" {
			if out.Users, out.MoreUsers, err = e.clientUsers(ctx, t, addr, span); err != nil {
				return nil, fail(err)
			}
		}
		if hasFindings(t.format.Name) {
			found, err := e.clientFindings(ctx, t, p, addr, span)
			if err != nil {
				return nil, fail(err)
			}
			if found != nil {
				out.Findings = append(out.Findings, found)
			}
		}
		if l := printLogOf(t); l != nil {
			prints, err := e.printsOf(ctx, t, l, addr, f.first, f.last, from, to)
			if err != nil {
				return nil, fail(err)
			}
			out.Prints = append(out.Prints, prints...)
		}
	}
	out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return out, nil
}
