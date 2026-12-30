package engine

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	duckdb "github.com/duckdb/duckdb-go/v2"
	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/ipranges"
)

// The allowlist (Options.Allowlist) names known-good clients: the
// suspicious clients query, which the panel, the blocklist, the suspects
// alert and the digest all run, leaves out the requests it covers. The
// queries look each client up once, with allowFunc, and test the user
// agents and paths of partial entries per request in SQL.

// allowFunc is allowlist.List.Client as SQL: allow_client(ip, version).
const allowFunc = "allow_client"

// AllowlistState is how the allowlist stands, for the dashboard.
type AllowlistState struct {
	Entries int `json:"entries"`
	// Error: the file has a problem, so nobody is left out until it is
	// fixed.
	Error string `json:"error,omitempty"`
	// Expired: entries past their until: date, which count no more.
	Expired int `json:"expired,omitempty"`
	// Show: the suspicious clients panel shows the clients the allowlist
	// covers, with an allowlisted column, rather than leave their
	// requests out (DashboardRequest.ShowKnown).
	Show bool `json:"show"`
}

// allowLookup answers the allowlist's list: and asn: entries from the
// crawler lists and GeoIP data in use.
type allowLookup struct {
	ranges *ipranges.Set
	geo    *geoip.DB
}

func (l allowLookup) InList(name string, a netip.Addr) bool { return l.ranges.InList(name, a) }

func (l allowLookup) ASN(a netip.Addr) uint64 {
	if l.geo == nil {
		return 0
	}
	return l.geo.Lookup(a.String()).ASN
}

func (e *Engine) allowLookup() allowLookup {
	return allowLookup{ranges: e.ranges(), geo: e.geoDB()}
}

// AllowlistOptions are what an allowlist's entries can use with these
// crawler lists and GeoIP data.
func AllowlistOptions(ranges *ipranges.Set, geo *geoip.DB) allowlist.Options {
	o := allowlist.Options{ASN: geo != nil}
	if ranges != nil {
		o.Lists = ranges.Loaded
	}
	return o
}

type allowUDF struct{ e *Engine }

func (f allowUDF) Config() duckdb.ScalarFuncConfig {
	s, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	n, _ := duckdb.NewTypeInfo(duckdb.TYPE_BIGINT)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{s, n}, ResultTypeInfo: s}
}

// errAllowChanged: a query named a version of the list the file has since
// moved well past.
var errAllowChanged = errors.New("the allowlist changed while the query was made: run it again")

func (f allowUDF) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		ip, _ := v[0].(string)
		ver, _ := v[1].(int64)
		l := f.e.opts.Allowlist.Version(ver)
		if l == nil {
			return nil, errAllowChanged
		}
		return nonEmpty(l.Client(ip, f.e.allowLookup())), nil
	}}
}

// registerAllow adds allowFunc to the database, when there is an allowlist.
func (e *Engine) registerAllow(ctx context.Context) error {
	if e.opts.Allowlist == nil {
		return nil
	}
	c, err := e.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	return duckdb.RegisterScalarUDF(c, allowFunc, allowUDF{e})
}

// AllowlistFile is the known-good clients' file, nil when it is off.
func (e *Engine) AllowlistFile() *allowlist.File { return e.opts.Allowlist }

// allowList is the allowlist as the file says now: nil when there is none
// or it is empty. err is the file's problem, if it has one; the list is
// nil then too.
func (e *Engine) allowList() (*allowlist.List, error) {
	if e.opts.Allowlist == nil {
		return nil, nil
	}
	l, err := e.opts.Allowlist.Current()
	if err != nil || l.Empty() {
		return nil, err
	}
	return l, nil
}

// allowState is the allowlist's state for the dashboard; nil without one.
func (e *Engine) allowState(show bool) *AllowlistState {
	if e.opts.Allowlist == nil {
		return nil
	}
	l, err := e.opts.Allowlist.Current()
	st := &AllowlistState{Show: show}
	if err != nil {
		st.Error = err.Error()
	} else {
		st.Entries, st.Expired = len(l.Entries), len(l.Expired)
	}
	return st
}

// allowSQL is the allowlist as SQL over {t}'s rows, with the dashboard's
// placeholders: cte, the "known" CTE with each client's verdict (known_k,
// as allowlist.List.Client gives it), or "" when no entry names
// addresses; join, to follow FROM {t} so a row has its client's verdict;
// and row, true for a request the list covers.
func allowSQL(l *allowlist.List) (cte, join, row string) {
	var or []string
	if l.HasClientEntries() {
		cte = fmt.Sprintf(`known AS MATERIALIZED (
  SELECT known_ip, %s(known_ip, %d) AS known_k
  FROM (SELECT DISTINCT CAST({client} AS VARCHAR) AS known_ip FROM {t} WHERE {where})
)`, allowFunc, l.Version)
		join = "\n    LEFT JOIN known ON known_ip = CAST({client} AS VARCHAR)"
		if l.HasWhole() {
			or = append(or, wholeSQL)
		}
	}
	or = append(or, partialSQL(l)...)
	row = "coalesce(" + strings.Join(or, "\n        OR ") + ", false)"
	return cte, join, row
}

// wholeSQL is true for a request whose client an entry covers whole.
const wholeSQL = "starts_with(known_k, '*')"

// partialSQL is, for each of l's partial entries (l.Partial), whether a
// request is one it covers.
func partialSQL(l *allowlist.List) []string {
	var out []string
	for i, idx := range l.Partial {
		en := l.Entries[idx]
		var and []string
		if en.HasAddress() {
			and = append(and, fmt.Sprintf("contains(known_k, ',%d,')", i))
		}
		if en.UA != "" {
			and = append(and, "contains(lower(coalesce(CAST({ua} AS VARCHAR), '')), "+sqlText(en.UA)+")")
		}
		switch {
		case en.Path != "" && en.Under:
			and = append(and, "starts_with(CAST({raw_path} AS VARCHAR), "+sqlText(en.Path)+")")
		case en.Path != "":
			and = append(and, "CAST({raw_path} AS VARCHAR) = "+sqlText(en.Path))
		}
		out = append(out, "("+strings.Join(and, " AND ")+")")
	}
	return out
}

// sqlText is s as a SQL string that nothing can read into: it is written
// in hex, so no quote in it ends the string, and no {placeholder} in it
// is filled in when the query's fields and range are.
func sqlText(s string) string {
	return "decode(unhex('" + hex.EncodeToString([]byte(s)) + "'))"
}

// allowedSQL counts the requests in the range the allowlist covers, and
// their clients: what the dashboard says it left out.
func allowedSQL(l *allowlist.List) string {
	cte, join, row := allowSQL(l)
	if cte != "" {
		cte = "WITH " + cte + "\n"
	}
	return cte + `SELECT count(*) AS requests, count(DISTINCT CAST({client} AS VARCHAR)) AS clients
FROM {t}` + join + `
WHERE {where}
  AND ` + row
}

// StaleDays is how far back, from the newest log, a review looks for the
// last request each entry covered: one that covered none is stale.
const StaleDays = 30

// AllowlistReview is how each entry of the allowlist did, so a list can
// be kept short: an entry nothing matches any more is one less blind spot
// when it goes.
type AllowlistReview struct {
	Table string    `json:"table"`
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	// Since is how far back LastSeen looks: StaleDays before the newest
	// log, or the oldest if that is later. Days is how many days that is.
	Since   time.Time     `json:"since"`
	Days    int           `json:"days"`
	Entries []ReviewEntry `json:"entries"`
}

// ReviewEntry is one entry of a review. Each request counts for one entry:
// the first that covers all of its client's requests, else the first of
// the others, in the file's order.
type ReviewEntry struct {
	Line    int    `json:"line"`
	Text    string `json:"text"`
	Until   string `json:"until,omitempty"`
	Expired bool   `json:"expired,omitempty"`
	// Requests and Clients it covered in the range.
	Requests int64 `json:"requests"`
	Clients  int64 `json:"clients"`
	// LastSeen is the last request it covered since Since.
	LastSeen *time.Time `json:"last_seen,omitempty"`
	// Stale: in effect, but it covered nothing since Since.
	Stale bool `json:"stale,omitempty"`
}

// ErrNoAllowlist is for a review without an allowlist.
var ErrNoAllowlist = errors.New("there is no allowlist (--allowlist off)")

// ReviewAllowlist counts what each allowlist entry covered in req's range
// on its table, and when each last covered a request. req's filters are
// left out: an entry is judged on all the traffic.
func (e *Engine) ReviewAllowlist(ctx context.Context, req DashboardRequest) (*AllowlistReview, error) {
	if e.opts.Allowlist == nil {
		return nil, ErrNoAllowlist
	}
	l, err := e.opts.Allowlist.Current()
	if err != nil {
		return nil, err
	}
	req.Filter = DashboardFilter{}
	sc, err := e.scope(ctx, req)
	if err != nil {
		return nil, err
	}
	if sc.spec == nil {
		return nil, fmt.Errorf("%s has no clients to judge the allowlist by: pick a table of HTTP logs", sc.tbl.name)
	}
	since := sc.dataTo.Add(-StaleDays * 24 * time.Hour)
	if since.Before(sc.dataFrom) {
		since = sc.dataFrom
	}
	rv := &AllowlistReview{Table: sc.tbl.name, From: sc.from, To: sc.to, Since: since,
		Days: int(math.Round(sc.dataTo.Sub(since).Hours() / 24))}
	byLine := map[int]*ReviewEntry{}
	for _, en := range l.Entries {
		rv.Entries = append(rv.Entries, ReviewEntry{Line: en.Line, Text: en.Text, Until: en.UntilDate()})
	}
	for _, en := range l.Expired {
		rv.Entries = append(rv.Entries, ReviewEntry{Line: en.Line, Text: en.Text, Until: en.UntilDate(), Expired: true})
	}
	slices.SortFunc(rv.Entries, func(a, b ReviewEntry) int { return a.Line - b.Line })
	for i := range rv.Entries {
		byLine[rv.Entries[i].Line] = &rv.Entries[i]
	}
	if len(l.Entries) > 0 {
		if err := e.reviewHits(ctx, l, sc, since, byLine); err != nil {
			return nil, err
		}
	}
	for i := range rv.Entries {
		r := &rv.Entries[i]
		r.Stale = !r.Expired && r.LastSeen == nil
	}
	return rv, nil
}

// reviewHits fills in what each entry in effect covered.
func (e *Engine) reviewHits(ctx context.Context, l *allowlist.List, sc *dashScope, since time.Time, byLine map[int]*ReviewEntry) error {
	cte, join, _ := allowSQL(l)
	var whens []string
	if cte != "" {
		whens = append(whens, "WHEN "+wholeSQL+" THEN CAST(substr(known_k, 2) AS INTEGER)")
	}
	for i, cond := range partialSQL(l) {
		whens = append(whens, fmt.Sprintf("WHEN %s THEN %d", cond, l.Entries[l.Partial[i]].Line))
	}
	if cte != "" {
		cte = "WITH " + cte + "\n"
	}
	from, to := sc.from, sc.to
	lo, hi := from, to
	if since.Before(lo) {
		lo = since
	}
	if sc.dataTo.After(hi) {
		hi = sc.dataTo
	}
	q := cte + `SELECT line,
       count(*) FILTER (WHERE time >= {from} AND time < {to}) AS requests,
       count(DISTINCT client) FILTER (WHERE time >= {from} AND time < {to}) AS clients,
       max(time) FILTER (WHERE time >= {since}) AS last_seen
FROM (
  SELECT time, CAST({client} AS VARCHAR) AS client,
         CASE ` + strings.Join(whens, "\n              ") + ` END AS line
  FROM {t}` + join + `
  WHERE {where}
)
WHERE line IS NOT NULL
GROUP BY line`
	spec := sc.spec
	q = strings.NewReplacer("{client}", spec.Client, "{raw_path}", spec.Path, "{ua}", spec.UserAgent).Replace(q)
	q = strings.NewReplacer("{t}", sc.tbl.name, "{from}", tsLiteral(from), "{to}", tsLiteral(to), "{since}", tsLiteral(since),
		"{where}", fmt.Sprintf("time >= %s AND time < %s", tsLiteral(lo), tsLiteral(hi))).Replace(q)
	rows, err := e.db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var line, requests, clients int64
		var last sql.NullTime
		if err := rows.Scan(&line, &requests, &clients, &last); err != nil {
			return err
		}
		r := byLine[int(line)]
		if r == nil {
			continue
		}
		r.Requests, r.Clients = requests, clients
		if last.Valid {
			t := last.Time.UTC()
			r.LastSeen = &t
		}
	}
	return rows.Err()
}
