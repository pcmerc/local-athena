package engine

import (
	"database/sql/driver"
	"strings"

	duckdb "github.com/duckdb/duckdb-go/v2"

	"github.com/pcmerc/local-athena/internal/ipranges"
)

// Your own servers and the addresses on the known-bad lists. A scanner on
// one of them that knocks at the door is an ordinary day; a server of yours
// that connects out to one may be controlled from it. Flow and firewall logs
// have both, and the answers to the first look like the second: what
// counts is which side started. In DNS logs it is a name that resolved to
// such an address.
//
// Each of these boards has a panel of them (known_bad) and an alert metric
// (knownbad), when the lists are downloaded.

// flowCols are the columns of a log of flows that say who connected where.
type flowCols struct {
	src, dst, sport, dport string
	flags                  string // the TCP flags seen, OR-ed; "" where not logged
	stopped                string // SQL for a flow that was turned away or lost
	mb                     string // SQL for the megabytes of a group of flows
}

var flowLogs = map[string]flowCols{
	"vpc": {src: "srcaddr", dst: "dstaddr", sport: "srcport", dport: "dstport", flags: "tcp_flags",
		stopped: "action = 'REJECT'", mb: "round(coalesce(sum(bytes), 0) / 1e6, 1)"},
	"tgw": {src: "srcaddr", dst: "dstaddr", sport: "srcport", dport: "dstport", flags: "tcp_flags",
		stopped: tgwLost, mb: tgwMB},
	"netfw": {src: "src_ip", dst: "dest_ip", sport: "src_port", dport: "dest_port",
		stopped: "action = 'blocked'", mb: "round(coalesce(sum(bytes), 0) / 1e6, 1)"},
}

// ephemeral is where the ports a system gives its own connections begin on
// Linux; Windows starts higher, and a NAT gateway lower.
const ephemeral = "32768"

// started is SQL for a flow whose source opened the connection. The TCP
// flags tell where they are logged: a SYN alone opened it, a SYN with an ACK
// answered. Flags of the middle of a connection say nothing, so
// then, as for UDP, the ports tell: one's own for each connection against
// that of a service. A log with neither says nothing of it, and is taken
// for the worse.
func (c flowCols) started() string {
	ports := "CASE WHEN " + c.sport + " >= " + ephemeral + " AND " + c.dport + " < " + ephemeral + " THEN true" +
		" WHEN " + c.dport + " >= " + ephemeral + " AND " + c.sport + " < " + ephemeral + " THEN false" +
		" WHEN " + c.sport + " IS NULL THEN coalesce(" + c.dport + " < " + ephemeral + ", true)" +
		" ELSE coalesce(" + c.dport + " < " + c.sport + ", false) END"
	if c.flags == "" {
		return "(" + ports + ")"
	}
	return "(CASE " + c.flags + " & 18 WHEN 2 THEN true WHEN 18 THEN false ELSE " + ports + " END)"
}

// toBad is SQL for a flow the source started to a known-bad address. It
// looks up only the flows it must.
func (c flowCols) toBad() string {
	return "(CASE WHEN " + c.started() + " THEN _known_bad(CAST(" + c.dst + " AS VARCHAR)) ELSE false END)"
}

// resolvedBad is SQL for a DNS query answered with a known-bad address.
const resolvedBad = "(CASE WHEN len(answers) > 0 THEN _known_bad(array_to_string(list_transform(answers, lambda a: a.Rdata), ' ')) ELSE false END)"

// knownBadSQL is the panel's query for a kind of log, with the board's
// placeholders: each address is looked up once.
func knownBadSQL(kind string) string {
	c, ok := flowLogs[kind]
	if !ok {
		return `WITH ans AS (
  SELECT domain, a AS address, srcaddr, count(*) AS n, min(time) AS first, max(time) AS last
  FROM (SELECT domain, CAST(srcaddr AS VARCHAR) AS srcaddr, time, unnest(list_transform(answers, lambda x: x.Rdata)) AS a
        FROM {t} WHERE {where} AND len(answers) > 0)
  GROUP BY 1, 2, 3
),
bad AS MATERIALIZED (
  SELECT address, ip_known_bad(address) AS list
  FROM (SELECT DISTINCT address FROM ans WHERE regexp_matches(address, '^[0-9a-fA-F.:]+$'))
  WHERE ip_known_bad(address) IS NOT NULL
)
SELECT domain, address AS dest, any_value(list) AS list, sum(n) AS queries, count(DISTINCT srcaddr) AS clients,
       arg_max(srcaddr, (n, srcaddr)) AS client_ip, min(first) AS first_seen, max(last) AS last_seen
FROM ans JOIN bad USING (address)
GROUP BY 1, 2
ORDER BY queries DESC, domain, dest
LIMIT 15`
	}
	return strings.NewReplacer("{src}", c.src, "{dst}", c.dst, "{dport}", c.dport, "{started}", c.started(),
		"{stopped}", "coalesce("+c.stopped+", false)", "{mb}", c.mb).Replace(`WITH bad AS MATERIALIZED (
  SELECT address, ip_known_bad(address) AS list
  FROM (
    SELECT DISTINCT CAST({dst} AS VARCHAR) AS address FROM {t} WHERE {where}
    UNION
    SELECT DISTINCT CAST({src} AS VARCHAR) FROM {t} WHERE {where}
  )
  WHERE ip_known_bad(address) IS NOT NULL
)
SELECT what, client_ip, dest, list, flows, stopped, mb, ports, first_seen, last_seen
FROM (
  SELECT 'your side connected out' AS what, CAST({src} AS VARCHAR) AS client_ip, CAST({dst} AS VARCHAR) AS dest, any_value(list) AS list,
         count(*) AS flows, count(*) FILTER (WHERE {stopped}) AS stopped, {mb} AS mb,
         array_to_string(list_slice(list_sort(list(DISTINCT {dport})), 1, 5), ', ') AS ports, min(time) AS first_seen, max(time) AS last_seen, 0 AS rank
  FROM {t} JOIN bad ON address = CAST({dst} AS VARCHAR)
  WHERE {where} AND {started}
  GROUP BY 2, 3
  UNION ALL
  SELECT 'it connected in', CAST({src} AS VARCHAR), CAST({dst} AS VARCHAR), any_value(list),
         count(*), 0, {mb},
         array_to_string(list_slice(list_sort(list(DISTINCT {dport})), 1, 5), ', '), min(time), max(time), 1
  FROM {t} JOIN bad ON address = CAST({src} AS VARCHAR)
  WHERE {where} AND {started} AND NOT {stopped}
  GROUP BY 2, 3
)
ORDER BY rank, flows DESC, client_ip, dest
LIMIT 25`)
}

// knownBadKinds are the logs that have the panel and the metric.
var knownBadKinds = []string{"vpc", "tgw", "netfw", "resolver"}

func init() {
	for _, k := range knownBadKinds {
		m := boardMetric{key: "knownbad", cond: resolvedBad, who: "srcaddr", lists: true,
			one: "query answered with a known-bad address", many: "queries answered with a known-bad address"}
		if c, ok := flowLogs[k]; ok {
			m.cond, m.who = c.toBad(), c.src
			m.one, m.many = "flow to a known-bad address", "flows to known-bad addresses"
			if k == "netfw" {
				m.one, m.many = "event to a known-bad address", "events to known-bad addresses"
			}
		}
		// Last: the figures compared and watched for anomalies are those
		// before it (plain).
		boardRules[k].metrics = append(boardRules[k].metrics, m)
		digestFigures[k] = append(digestFigures[k], digestFigure{key: "knownbad", label: m.many})
	}
}

// plain are the metrics that need no list: what is compared before and after
// a change, and against the normal range. One flow to a known-bad
// address is one too many, whatever is normal.
func (b *boardAlerts) plain() []boardMetric {
	n := len(b.metrics)
	for n > 0 && b.metrics[n-1].lists {
		n--
	}
	return b.metrics[:n]
}

// ruleLists says what a rule on the known-bad lists is missing: without
// them it would find nothing, and say all is well.
func (e *Engine) ruleLists(r AlertRule) error {
	b := boardRules[r.Kind]
	if b == nil || e.knownBad() {
		return nil
	}
	if m := b.metric(r.Metric); m == nil || !m.lists {
		return nil
	}
	if e.hide.Load().Addresses() {
		return errAddressesHidden
	}
	return ErrNoBadLists
}

// anyBadFunc is _known_bad(addresses): whether one of the addresses in a
// text, with spaces between them, is on a known-bad list. Unlike
// ip_known_bad it is false without the lists.
type anyBadFunc struct{ set *ipranges.Set }

func (anyBadFunc) Config() duckdb.ScalarFuncConfig {
	in, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	out, _ := duckdb.NewTypeInfo(duckdb.TYPE_BOOLEAN)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{in}, ResultTypeInfo: out}
}

func (f anyBadFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		s, _ := v[0].(string)
		if !f.set.HasBad() {
			return false, nil
		}
		for a := range strings.FieldsSeq(s) {
			if f.set.Bad(a) != "" {
				return true, nil
			}
		}
		return false, nil
	}}
}
