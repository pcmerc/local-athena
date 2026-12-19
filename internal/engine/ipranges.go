package engine

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"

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

// ErrNoRanges is what the functions say without the lists.
var ErrNoRanges = errors.New("no crawler or cloud IP ranges: run `local-athena ipranges download`")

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
	return nil
}

// RangesInfo describes the crawler and cloud lists in use.
type RangesInfo struct {
	Lists     []ipranges.List `json:"lists"`
	Functions []SQLFunction   `json:"functions"`
}

func (e *Engine) rangesInfo() *RangesInfo {
	if e.opts.IPRanges == nil {
		return nil
	}
	return &RangesInfo{Lists: e.opts.IPRanges.Lists(), Functions: RangeFunctions}
}

// crawlers and clouds: whether the lists of each kind are loaded.
func (e *Engine) crawlers() bool { return e.opts.IPRanges.HasCrawlers() }
func (e *Engine) clouds() bool   { return e.opts.IPRanges.HasClouds() }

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
ORDER BY requests DESC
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
ORDER BY requests DESC
LIMIT 25;`, d.Client, d.Status, t.name)})
	}
	return out
}
