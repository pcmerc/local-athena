package engine

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"

	duckdb "github.com/duckdb/duckdb-go/v2"
	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/ipranges"
)

// RangeFunctions are the SQL functions over the downloaded crawler and
// cloud IP ranges. They take addresses as text (a port or brackets are
// fine) and return NULL when the lists don't say.
var RangeFunctions = []SQLFunction{
	{"ip_crawler", "the company whose crawlers are published to use the address: Google, Bing, Apple or OpenAI"},
	{"ip_cloud", "the cloud, service and region of the address, such as AWS EC2 us-east-1 or Google Cloud europe-west1"},
	{"fake_bot", "fake_bot(user_agent, ip): the crawler the user agent says it is, when the address isn't one its company publishes"},
}

// ListFunctions are the SQL functions over the known-bad and Tor lists.
// Without those lists they fail, saying how to get them, rather than
// answer NULL, which would read as "not on any".
var ListFunctions = []SQLFunction{
	{"ip_known_bad", "the known-bad lists the address is on: Spamhaus DROP (with its SBL ID), a Feodo Tracker botnet server, AbuseIPDB (with its score, 0 to 100), joined by ; ; NULL for none"},
	{"is_tor", "is_tor(ip): true for a Tor exit"},
}

// ErrNoRanges is what the functions say without the lists.
var ErrNoRanges = errors.New("no crawler or cloud IP ranges: run `local-athena ipranges download`")

// ErrNoBadLists and ErrNoTorList: what ip_known_bad and is_tor say
// without their lists.
var (
	ErrNoBadLists = errors.New("no known-bad address lists: run `local-athena ipranges download known-bad` (or abuseipdb, with --abuseipdb-key)")
	ErrNoTorList  = errors.New("no Tor exit list: run `local-athena ipranges download tor`")
)

type rangeFunc struct {
	set  *ipranges.Set
	args int
	get  func(s *ipranges.Set, v []string) string
}

func (f *rangeFunc) Config() duckdb.ScalarFuncConfig {
	var in []duckdb.TypeInfo
	for i := 0; i < f.args; i++ {
		t, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
		in = append(in, t)
	}
	out, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	return duckdb.ScalarFuncConfig{InputTypeInfos: in, ResultTypeInfo: out}
}

func (f *rangeFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		if f.set == nil {
			return nil, ErrNoRanges
		}
		args := make([]string, len(v))
		for i := range v {
			args[i], _ = v[i].(string)
		}
		return nonEmpty(f.get(f.set, args)), nil
	}}
}

// registerRanges adds the functions to the database. Without the lists
// they exist, and say how to get them.
func (e *Engine) registerRanges(ctx context.Context) error {
	c, err := e.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	set := e.opts.IPRanges
	fns := map[string]*rangeFunc{
		"ip_crawler": {set, 1, func(s *ipranges.Set, v []string) string { return s.Crawler(v[0]) }},
		"ip_cloud":   {set, 1, func(s *ipranges.Set, v []string) string { return s.Cloud(v[0]) }},
		"fake_bot":   {set, 2, func(s *ipranges.Set, v []string) string { return s.Fake(v[0], v[1]) }},
	}
	for _, g := range RangeFunctions {
		if err := duckdb.RegisterScalarUDF(c, g.Name, fns[g.Name]); err != nil {
			return fmt.Errorf("%s: %w", g.Name, err)
		}
	}
	if err := duckdb.RegisterScalarUDF(c, "ip_known_bad", badFunc{set}); err != nil {
		return fmt.Errorf("ip_known_bad: %w", err)
	}
	if err := duckdb.RegisterScalarUDF(c, "_known_bad", anyBadFunc{set}); err != nil {
		return fmt.Errorf("_known_bad: %w", err)
	}
	if err := duckdb.RegisterScalarUDF(c, "is_tor", torFunc{set}); err != nil {
		return fmt.Errorf("is_tor: %w", err)
	}
	return nil
}

// badFunc is ip_known_bad(ip).
type badFunc struct{ set *ipranges.Set }

func (badFunc) Config() duckdb.ScalarFuncConfig {
	t, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{t}, ResultTypeInfo: t}
}

func (f badFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		if !f.set.HasBad() {
			return nil, ErrNoBadLists
		}
		ip, _ := v[0].(string)
		return nonEmpty(f.set.Bad(ip)), nil
	}}
}

// torFunc is is_tor(ip).
type torFunc struct{ set *ipranges.Set }

func (torFunc) Config() duckdb.ScalarFuncConfig {
	in, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	out, _ := duckdb.NewTypeInfo(duckdb.TYPE_BOOLEAN)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{in}, ResultTypeInfo: out}
}

func (f torFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		if !f.set.HasTor() {
			return nil, ErrNoTorList
		}
		ip, _ := v[0].(string)
		return f.set.Tor(ip), nil
	}}
}

// RangesInfo describes the crawler and cloud lists in use.
type RangesInfo struct {
	Lists     []ipranges.List `json:"lists"`
	Functions []SQLFunction   `json:"functions"`
}

func (e *Engine) rangesInfo() *RangesInfo {
	if e.ranges() == nil {
		return nil
	}
	return &RangesInfo{Lists: e.ranges().Lists(), Functions: e.rangeFunctions()}
}

// rangeFunctions are the functions the lists loaded answer.
func (e *Engine) rangeFunctions() []SQLFunction {
	fns := append([]SQLFunction(nil), RangeFunctions...)
	if e.knownBad() {
		fns = append(fns, ListFunctions[0])
	}
	if e.tor() {
		fns = append(fns, ListFunctions[1])
	}
	return fns
}

// crawlers, clouds, knownBad and tor: whether the lists of each kind are
// loaded.
func (e *Engine) crawlers() bool { return e.ranges().HasCrawlers() }
func (e *Engine) clouds() bool   { return e.ranges().HasClouds() }
func (e *Engine) knownBad() bool { return e.ranges().HasBad() }
func (e *Engine) tor() bool      { return e.ranges().HasTor() }

// listedSQL is SQL for what the known-bad and Tor lists say of the
// address in ip (an expression), for a column people read: "Tor exit",
// "Spamhaus DROP SBL256894", or both; NULL for neither. "" when neither
// kind of list is loaded.
func (e *Engine) listedSQL(ip string) string {
	var parts []string
	if e.knownBad() {
		parts = append(parts, "ip_known_bad("+ip+")")
	}
	if e.tor() {
		parts = append(parts, "CASE WHEN is_tor("+ip+") THEN 'Tor exit' END")
	}
	if len(parts) == 0 {
		return ""
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return "nullif(concat_ws('; ', " + strings.Join(parts, ", ") + "), '')"
}

// rangeSamples are sample queries over an HTTP table with the lists: fake
// crawlers, and requests per cloud. Each client is looked up once.
func (e *Engine) rangeSamples(t *tableSet, prefix bool) []Sample {
	d := t.format.Dash
	if d == nil || d.Client == "" {
		return nil
	}
	name := func(n string) string {
		if prefix {
			return t.format.Title + ": " + n
		}
		return n
	}
	var out []Sample
	cloudCol := ""
	if e.clouds() {
		cloudCol = "ip_cloud(client_ip) AS cloud, "
	}
	if e.crawlers() && d.UserAgent != "" {
		out = append(out, Sample{name("Fake crawlers"), fmt.Sprintf(`-- Clients that say they are Googlebot, bingbot, GPTBot... from an
-- address their company doesn't publish for its crawlers.
WITH c AS (
  SELECT CAST(%[1]s AS VARCHAR) AS client_ip, %[2]s AS user_agent,
         count(*) AS requests, min(time) AS first_seen, max(time) AS last_seen
  FROM %[3]s
  WHERE regexp_matches(lower(coalesce(%[2]s, '')), %[4]s)
  GROUP BY 1, 2
)
SELECT fake_bot(user_agent, client_ip) AS says_it_is, client_ip, %[5]srequests,
       first_seen, last_seen, user_agent
FROM c
WHERE fake_bot(user_agent, client_ip) IS NOT NULL
ORDER BY requests DESC, client_ip, user_agent
LIMIT 100;`, d.Client, d.UserAgent, t.name, alb.SQLString(ipranges.ClaimPattern), cloudCol)})
	}
	if e.clouds() {
		out = append(out, Sample{name("Requests from clouds"), fmt.Sprintf(`WITH c AS (
  SELECT CAST(%[1]s AS VARCHAR) AS ip, count(*) AS n,
         count(*) FILTER (WHERE %[2]s BETWEEN 400 AND 499) AS n4
  FROM %[3]s
  GROUP BY 1
)
SELECT coalesce(ip_cloud(ip), 'not a listed cloud address') AS cloud,
       sum(n) AS requests, count(*) AS clients, sum(n4) AS "4xx"
FROM c
GROUP BY 1
ORDER BY requests DESC, cloud
LIMIT 25;`, d.Client, d.Status, t.name)})
	}
	return out
}

// listedCond adds the listed filter, if any, to conds: the requests of
// clients (client, a column of table) that are Tor exits (tor), on a
// known-bad list (known-bad), or on neither (none). Each client is
// looked up once.
func (e *Engine) listedCond(conds []string, table, client, v string) ([]string, error) {
	if v == "" {
		return conds, nil
	}
	if client == "" {
		return nil, errors.New("these logs have no client address to filter by")
	}
	var match string
	if e.hide.Load().Addresses() {
		return nil, errAddressesHidden
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "tor":
		if !e.tor() {
			return nil, ErrNoTorList
		}
		match = "is_tor(ip)"
	case "known-bad":
		if !e.knownBad() {
			return nil, ErrNoBadLists
		}
		match = "ip_known_bad(ip) IS NOT NULL"
	case "none":
		var not []string
		if e.knownBad() {
			not = append(not, "ip_known_bad(ip) IS NULL")
		}
		if e.tor() {
			not = append(not, "NOT is_tor(ip)")
		}
		if len(not) == 0 {
			return nil, errors.New("no known-bad or Tor lists: run `local-athena ipranges download known-bad tor`")
		}
		match = strings.Join(not, " AND ")
	default:
		return nil, fmt.Errorf("listed filter %q: use tor, known-bad or none", v)
	}
	return append(conds, fmt.Sprintf("CAST(%s AS VARCHAR) IN (SELECT ip FROM (SELECT DISTINCT CAST(%s AS VARCHAR) AS ip FROM %s) WHERE %s)",
		client, client, table, match)), nil
}

// listedPanelSQL is the listed panel's query, with the dashboard's
// placeholders: the requests from Tor exits, and from addresses on a
// known-bad list, with which lists; "" without those lists. Each client
// is looked up once.
func (e *Engine) listedPanelSQL() string {
	bad, tor := e.knownBad(), e.tor()
	if !bad && !tor {
		return ""
	}
	badCol, torCol := "CAST(NULL AS VARCHAR)", "false"
	if bad {
		badCol = "ip_known_bad(ip)"
	}
	if tor {
		torCol = "is_tor(ip)"
	}
	return `WITH c AS (
  SELECT CAST({client} AS VARCHAR) AS ip,
         count(*) AS n,
         count(*) FILTER (WHERE {status} BETWEEN 400 AND 499) AS n4,
         count(*) FILTER (WHERE {status} >= 500) AS n5,
         max(time) AS last_seen
  FROM {t}
  WHERE {where}
  GROUP BY 1
),
l AS (SELECT c.*, ` + badCol + ` AS bad, ` + torCol + ` AS tor FROM c),
total AS (SELECT sum(n) AS total FROM c),
rows AS (
  SELECT 'known-bad' AS listed, ip, n, n4, n5, last_seen,
         string_split(regexp_replace(bad, ' (SBL|score )[0-9]+', '', 'g'), '; ') AS lists
  FROM l WHERE bad IS NOT NULL
  UNION ALL
  SELECT 'tor', ip, n, n4, n5, last_seen, ['Tor exits'] FROM l WHERE tor
)
SELECT listed,
       array_to_string(list_sort(list_distinct(flatten(list(lists)))), ', ') AS lists,
       sum(n) AS requests,
       round(100.0 * sum(n) / any_value(total), 2) AS "share %",
       count(*) AS clients,
       sum(n4) AS "4xx",
       sum(n5) AS "5xx",
       max(last_seen) AS last_seen
FROM rows CROSS JOIN total
GROUP BY 1
ORDER BY 1`
}
