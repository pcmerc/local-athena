package engine

import (
	"context"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"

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
	return allowLookup{ranges: e.opts.IPRanges, geo: e.opts.GeoIP}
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
		st.Entries = len(l.Entries)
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
		or = append(or, "starts_with(known_k, '*')")
	}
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
		or = append(or, "("+strings.Join(and, " AND ")+")")
	}
	row = "coalesce(" + strings.Join(or, "\n        OR ") + ", false)"
	return cte, join, row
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
