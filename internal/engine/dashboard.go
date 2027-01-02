package engine

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sync/semaphore"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// DashboardFilter narrows the dashboard. Empty fields match everything.
type DashboardFilter struct {
	Group     string `json:"group,omitempty"`  // a load balancer, distribution or bucket
	Path      string `json:"path,omitempty"`   // a path pattern, as the panels show it
	Target    string `json:"target,omitempty"` // what the targets panel lists, such as ip:port
	ClientIP  string `json:"client_ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	UAKind    string `json:"ua_kind,omitempty"` // a kind of client, by its user agent: browser, bot…
	Status    string `json:"status,omitempty"`  // 502, 4xx or 5xx
	Country   string `json:"country,omitempty"` // the client's, by GeoIP: US, or - for unknown
	ASN       string `json:"asn,omitempty"`     // the client's network, by GeoIP: AS16509, or -
	TLS       string `json:"tls,omitempty"`     // a TLS version, such as TLSv1.2, or none for plain HTTP
	Source    string `json:"source,omitempty"`  // a source's short name, with several sources
	// Latency: a band of response times, in seconds, as lo-hi (either end
	// may be left out): 0.5-1, or 10- for 10 s and slower.
	Latency string `json:"latency,omitempty"`
	// Listed: the client by the known-bad and Tor lists: tor (a Tor
	// exit), known-bad (on a known-bad list) or none (on neither).
	Listed string `json:"listed,omitempty"`

	// The boards' own (see boards).
	Action    string `json:"action,omitempty"`    // WAF: ALLOW, BLOCK, …; VPC: ACCEPT, REJECT; firewall: blocked, allowed; Resolver: DNS Firewall's BLOCK, ALERT; NLB, ALB connections, ALB health checks, CloudTrail, CloudWatch: how it went
	Rule      string `json:"rule,omitempty"`      // WAF: the rule that decided, or a COUNT rule that matched; firewall: a signature, or its ID
	Label     string `json:"label,omitempty"`     // WAF: a label a rule added; VPC: a Kubernetes pod's label, app=checkout
	Host      string `json:"host,omitempty"`      // WAF: the Host header; firewall: the TLS SNI or HTTP Host
	Dest      string `json:"dest,omitempty"`      // VPC, firewall: the destination address
	Port      string `json:"port,omitempty"`      // VPC, firewall: the destination port; ALB connections: the listener's
	Protocol  string `json:"protocol,omitempty"`  // VPC, firewall: TCP, UDP, ICMP, …
	Interface string `json:"interface,omitempty"` // VPC: the network interface
	Domain    string `json:"domain,omitempty"`    // Resolver: a name looked up, and the names under it
	Rcode     string `json:"rcode,omitempty"`     // Resolver: NOERROR, NXDOMAIN, SERVFAIL, …; ALB health checks: the target's status code, or no answer
	QType     string `json:"qtype,omitempty"`     // Resolver: A, AAAA, TXT, …
	Listener  string `json:"listener,omitempty"`  // NLB: a TLS listener's ID

	Service  string `json:"service,omitempty"`  // CloudTrail: ec2, iam, …
	Event    string `json:"event,omitempty"`    // CloudTrail: an API call, such as RunInstances
	Actor    string `json:"actor,omitempty"`    // CloudTrail: who made the call, in short; ALB connections: the client certificate's subject
	Region   string `json:"region,omitempty"`   // CloudTrail: the region it went to
	Error    string `json:"error,omitempty"`    // CloudTrail, ALB connections: an error code, such as AccessDenied; ALB health checks: why they failed
	Level    string `json:"level,omitempty"`    // CloudWatch: ERROR, WARN, …, or - for none
	Function string `json:"function,omitempty"` // CloudWatch: a Lambda function
	Stream   string `json:"stream,omitempty"`   // CloudWatch: a log stream
	Pattern  string `json:"pattern,omitempty"`  // CloudWatch: a message, as the errors panel shows it
	Request  string `json:"request,omitempty"`  // CloudWatch: a request ID

	TargetGroup string `json:"target_group,omitempty"` // ALB health checks: a target group's name
	Node        string `json:"node,omitempty"`         // ALB health checks: the load balancer node that made them
	Attachment  string `json:"attachment,omitempty"`   // Transit Gateway: an attachment's ID
	VPC         string `json:"vpc,omitempty"`          // Transit Gateway: a VPC at either end
	Tag         string `json:"tag,omitempty"`          // VPC: the value of a tag, of the instance, its group or its interface
	NextHop     string `json:"next_hop,omitempty"`     // VPC: where the traffic went next, an interface or a kind of one
	Cluster     string `json:"cluster,omitempty"`      // VPC: an Amazon EKS cluster, by its name
	Namespace   string `json:"namespace,omitempty"`    // VPC: a Kubernetes namespace in one
	Pod         string `json:"pod,omitempty"`          // VPC: a pod's name
	Resource    string `json:"resource,omitempty"`     // GuardDuty, Security Hub: the resource a finding is about
	Kind        string `json:"kind,omitempty"`         // Security Hub: threat, sensitive data, …
	Product     string `json:"product,omitempty"`      // Security Hub: what found it
	Fingerprint string `json:"fingerprint,omitempty"`  // WAF, Cloudflare: a client's TLS fingerprint, JA4 or JA3

	// perRow, with Lazy: values are looked up for each row rather than once
	// each, which reads all the files once more for every filter and every
	// time a query names the table. filterConds sets it.
	perRow bool
}

// valuesIn is where the values a filter looks up are listed from: table, or
// "" for each row's own.
func (f DashboardFilter) valuesIn(table string) string {
	if f.perRow {
		return ""
	}
	return table
}

// LatencyEdges split response times, in seconds, into the latency
// heatmap's bands: band 0 is below the first edge, band i is from edge i-1
// to edge i, and the last band is the last edge and slower.
var LatencyEdges = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}

// latencyBand is SQL for the band a time in seconds, lat, falls in.
func latencyBand(lat string) string {
	var b strings.Builder
	b.WriteString("CASE")
	for i, e := range LatencyEdges {
		fmt.Fprintf(&b, " WHEN %s < %s THEN %d", lat, strconv.FormatFloat(e, 'f', -1, 64), i)
	}
	fmt.Fprintf(&b, " ELSE %d END", len(LatencyEdges))
	return b.String()
}

// maxLatency is the most seconds a latency filter takes: a week.
const maxLatency = 7 * 24 * 3600

// latencyRange reads a latency filter: lo-hi in seconds, either end
// optional, lo below hi.
func latencyRange(s string) (lo, hi float64, hasLo, hasHi bool, err error) {
	bad := fmt.Errorf("response-time filter %q: give a range in seconds, such as 0.5-1, or 10- for 10 s and slower", s)
	a, b, ok := strings.Cut(strings.TrimSpace(s), "-")
	if !ok || len(s) > 40 {
		return 0, 0, false, false, bad
	}
	read := func(v string) (float64, bool, error) {
		v = strings.TrimSpace(v)
		if v == "" {
			return 0, false, nil
		}
		for _, r := range v {
			if !(r >= '0' && r <= '9' || r == '.') {
				return 0, false, bad
			}
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 0 || f > maxLatency {
			return 0, false, bad
		}
		return f, true, nil
	}
	if lo, hasLo, err = read(a); err != nil {
		return
	}
	if hi, hasHi, err = read(b); err != nil {
		return
	}
	if !hasLo && !hasHi || hasLo && hasHi && hi <= lo {
		return 0, 0, false, false, bad
	}
	return lo, hi, hasLo, hasHi, nil
}

// tlsVersions are the TLS filter's values, as the SQL each one stands for:
// a filter picks one, so nothing from the request reaches the SQL.
var tlsVersions = map[string]string{
	"SSLv3": "= 'SSLv3'", "TLSv1": "= 'TLSv1'", "TLSv1.1": "= 'TLSv1.1'",
	"TLSv1.2": "= 'TLSv1.2'", "TLSv1.3": "= 'TLSv1.3'", "none": "IS NULL",
}

// tlsExpr is a format's TLS column as text, NULL when not over TLS.
func tlsExpr(col string) string {
	return "NULLIF(NULLIF(CAST(" + col + " AS VARCHAR), ''), '-')"
}

// DashboardRequest picks the table, the time range [From, To) and filters.
// Last, in seconds, instead means the newest Last seconds of logs (-1: all
// of them). With neither: the last 24 hours of logs, or all of them if they
// span less. Table "" is the first table the dashboard can chart.
type DashboardRequest struct {
	Table  string          `json:"table"`
	From   string          `json:"from"`
	To     string          `json:"to"`
	Last   int             `json:"last"`
	Filter DashboardFilter `json:"filter"`
	// Compare picks what the "vs before" figures and the "what changed"
	// panel compare the range with, a period as long: "previous" (or ""),
	// the one just before; "day" or "week", the same hours a day or a week
	// earlier; or a time, the period starting then.
	Compare string `json:"compare,omitempty"`
	// Side puts a second line on the charts, beside the range's: "compare",
	// the period the range is compared with, moved onto the range; or
	// "group:NAME", the same range and filters on another load balancer
	// (bucket, distribution, web ACL, firewall, VPC…). "" for none.
	Side string `json:"side,omitempty"`
	// ShowKnown: the suspicious clients panel shows the clients the
	// allowlist covers, marked, instead of leaving their requests out.
	ShowKnown bool `json:"show_known,omitempty"`
}

// SideInfo says what the side_series panel holds: Mode "compare", the
// period [From, To), moved onto the range; or Mode "group", Group over
// the range.
type SideInfo struct {
	Mode  string `json:"mode"`
	Group string `json:"group,omitempty"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// sideScope is the rows side by side charts beside the range's.
type sideScope struct {
	info     *SideInfo
	from, to time.Time // the side's own period
	where    string    // its rows: the period and the filters
	conds    []string
	filter   DashboardFilter
	// offset is how far a row's time moves to land on the range's charts;
	// shift, that as SQL to add to it.
	offset time.Duration
	shift  string
}

// side works out req.Side for the scope; nil when it is off. cmpFrom and
// cmpTo are the period the range is compared with.
func (e *Engine) side(sc *dashScope, side string, cmpFrom, cmpTo time.Time) (*sideScope, error) {
	side = strings.TrimSpace(side)
	if side == "" {
		return nil, nil
	}
	period := func(from, to time.Time, conds []string) string {
		return strings.Join(append([]string{fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))}, conds...), "\n  AND ")
	}
	if side == "compare" {
		return &sideScope{
			info: &SideInfo{Mode: "compare", From: cmpFrom.Format(time.RFC3339), To: cmpTo.Format(time.RFC3339)},
			from: cmpFrom, to: cmpTo, where: period(cmpFrom, cmpTo, sc.conds), conds: sc.conds, filter: sc.filter,
			offset: sc.from.Sub(cmpFrom), shift: fmt.Sprintf(" + to_microseconds(%d)", sc.from.Sub(cmpFrom).Microseconds()),
		}, nil
	}
	name, ok := strings.CutPrefix(side, "group:")
	if !ok {
		return nil, errors.New(`side by side: pick "compare" or "group:" and a name`)
	}
	if name == "" {
		return nil, errors.New("side by side: name the one to chart beside the range")
	}
	if err := checkText("side by side", name); err != nil {
		return nil, err
	}
	if name == sc.filter.Group {
		return nil, errors.New("side by side: that is the one the charts already show; pick another")
	}
	f := sc.filter
	f.Group = name
	conds, err := e.filterConds(sc.spec, sc.board, sc.tbl.name, f, quote)
	if err != nil {
		return nil, err
	}
	return &sideScope{
		info: &SideInfo{Mode: "group", Group: name, From: sc.from.Format(time.RFC3339), To: sc.to.Format(time.RFC3339)},
		from: sc.from, to: sc.to, where: period(sc.from, sc.to, conds), conds: conds, filter: f,
	}, nil
}

// compareOffsets are the named comparisons, as how far back they look.
var compareOffsets = map[string]time.Duration{"day": 24 * time.Hour, "week": 7 * 24 * time.Hour}

// comparison works out the period to compare [from, to) with. It never
// overlaps the range: a choice that would (a day earlier, for a week's
// range) falls back to the period just before, with a note saying so.
func comparison(compare string, from, to time.Time) (mode string, start time.Time, note string, err error) {
	span := to.Sub(from)
	previous := func(why string) (string, time.Time, string, error) { return "previous", from.Add(-span), why, nil }
	switch c := strings.TrimSpace(compare); c {
	case "", "previous":
		return previous("")
	case "day", "week":
		if compareOffsets[c] < span {
			return previous(fmt.Sprintf("A %s earlier overlaps a range this long: compared with the period just before.", c))
		}
		return c, from.Add(-compareOffsets[c]), "", nil
	default:
		if len(c) > 40 {
			return "", time.Time{}, "", errors.New("cannot read the time to compare with")
		}
		t, err := ParseTime(c)
		if err != nil {
			return "", time.Time{}, "", fmt.Errorf("compare with: %w", err)
		}
		if t.Year() < 1970 || t.Year() > 2200 {
			return "", time.Time{}, "", errors.New("the time to compare with is out of range")
		}
		if t.Before(to) && t.Add(span).After(from) {
			return previous("The period to compare with overlaps the range: compared with the period just before.")
		}
		return "custom", t, "", nil
	}
}

// DashboardPanel is one of the dashboard's queries and its result.
type DashboardPanel struct {
	SQL    string  `json:"sql"`
	Result *Result `json:"result"`
	// Approx: its percentiles were read from hourly summaries, so are
	// within a few percent; its counts are exact.
	Approx bool `json:"approx,omitempty"`
	// Note: what it lacks yet, such as earlier days still being read.
	Note string `json:"note,omitempty"`
}

// Dashboard is everything the incident view draws.
type Dashboard struct {
	// Kind: http for HTTP logs; waf or vpc for the boards of AWS WAF and
	// VPC Flow Logs, whose panels are their own.
	Kind     string               `json:"kind"`
	Table    string               `json:"table"`
	Tables   []string             `json:"tables"` // every table the dashboard can chart
	Format   string               `json:"format"`
	Labels   logformat.DashLabels `json:"labels"`
	From     string               `json:"from"`
	To       string               `json:"to"`
	DataFrom string               `json:"data_from"`
	DataTo   string               `json:"data_to"`
	// What the range is compared with: previous, day, week or custom, the
	// period [CompareFrom, CompareTo), and why, if not what was asked.
	Compare       string `json:"compare"`
	CompareFrom   string `json:"compare_from"`
	CompareTo     string `json:"compare_to"`
	CompareNote   string `json:"compare_note,omitempty"`
	BucketSeconds int    `json:"bucket_seconds"`
	// HeatSeconds is the heatmaps' bucket, coarser than the charts'; their
	// first starts at HeatFrom (From, back to the minute), so each holds
	// whole minutes.
	HeatSeconds int    `json:"heat_seconds"`
	HeatFrom    string `json:"heat_from,omitempty"`
	// Approx: the range is long and the table big, so the totals, the
	// series and the latency heatmap were read from per-minute summaries.
	// Their counts are exact; p50/p95/p99 are within a few percent.
	Approx bool `json:"approx,omitempty"`
	// ApproxBand: the normal range was read from the summaries, at any
	// range: its counts are exact, its p95 within a few percent.
	ApproxBand bool `json:"approx_band,omitempty"`
	// LatencyEdges: the latency heatmap's bands, as LatencyEdges.
	LatencyEdges []float64                  `json:"latency_edges"`
	Filter       DashboardFilter            `json:"filter"`
	Panels       map[string]*DashboardPanel `json:"panels"`
	Groups       []string                   `json:"groups"`
	// Phases name the parts a request's time splits into, as the series'
	// ph0, ph1… columns (average seconds) and the time_paths panel show.
	Phases []string `json:"phases"`
	// Events marked in the range, in time order (the latest 200).
	Events []Event `json:"events"`
	// Deploys: target changes read from the logs, in time order; null when
	// the format's targets aren't servers (CloudFront, S3).
	Deploys []Deploy `json:"deploys"`
	// Changes: CloudTrail calls that changed things in the range (the
	// latest 200), in time order; null without CloudTrail logs or rules.
	Changes []InfraChange `json:"changes"`
	// Health: on ALB access logs, when their targets failed health checks
	// (the longest 50), in time order; null without health check logs.
	Health []HealthOutage `json:"health"`
	// SLOs: how each --slo objective stands on this table, over its own
	// period up to the newest log entry (null when none are set).
	SLOs []SLOStatus `json:"slos"`
	// Traceable: the "requests" panel's rows open in the trace view, by
	// TraceIDColumn when the logs have request IDs, else by time and client.
	Traceable     bool    `json:"traceable"`
	GeoIP         bool    `json:"geoip"` // countries and networks are on show
	TraceIDColumn string  `json:"trace_id_column"`
	ElapsedMS     float64 `json:"elapsed_ms"`
	// Pending: in a stream, the list panels still to come.
	Pending []string `json:"pending,omitempty"`
	// Side: what the side_series panel holds, when side by side is on.
	Side *SideInfo `json:"side,omitempty"`
	// Allowlist: how the allowlist stands, when there is one; its
	// allowlisted panel counts the requests and clients it covers in the
	// range, which the suspicious clients panel leaves out.
	Allowlist *AllowlistState `json:"allowlist,omitempty"`
	// Traps and Countries: how the trap paths and the countries served
	// stand, when some are set.
	Traps     *TrapState      `json:"traps,omitempty"`
	GuardDuty bool            `json:"guardduty,omitempty"` // its findings, or Security Hub's, count among the suspicious clients
	Countries *CountriesState `json:"countries_served,omitempty"`
}

// The TLS panels. oldTLS: versions browsers and AWS's current policies no
// longer accept. A strict policy also wants forward secrecy (ECDHE) and an
// AEAD cipher (GCM or ChaCha20) on TLS 1.2; TLS 1.3 ciphers all are.
const (
	oldTLS    = `IN ('SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1')`
	strictTLS = `(proto = 'TLSv1.3' OR proto = 'TLSv1.2' AND cipher LIKE 'ECDHE-%' AND (cipher LIKE '%GCM%' OR cipher LIKE '%CHACHA20%'))`
)

var tlsSQL = `WITH r AS (
  SELECT {tls_proto} AS proto, {tls_cipher} AS cipher, {client} AS client
  FROM {t}
  WHERE {where}
)
SELECT coalesce(proto, 'none') AS tls_version, coalesce(cipher, '-') AS cipher,
       count(*) AS requests,
       round(100.0 * count(*) / sum(count(*)) OVER (), 2) AS "share %",
       count(DISTINCT client) AS clients,
       CASE WHEN proto IS NULL THEN 'not encrypted (plain HTTP)'
            WHEN proto ` + oldTLS + ` THEN 'old protocol'
            WHEN regexp_matches(coalesce(cipher, ''), 'RC4|3DES|DES-CBC|NULL|EXPORT|MD5') THEN 'weak cipher'
            WHEN proto = 'TLSv1.2' AND NOT (cipher LIKE 'ECDHE-%' OR cipher LIKE 'DHE-%') THEN 'no forward secrecy'
            WHEN proto = 'TLSv1.2' AND NOT (cipher LIKE '%GCM%' OR cipher LIKE '%CHACHA20%') THEN 'CBC cipher'
            ELSE 'ok' END AS note
FROM r
GROUP BY ALL
ORDER BY requests DESC, tls_version, cipher
LIMIT 20`

var tlsPolicySQL = `WITH r AS (
  SELECT {tls_proto} AS proto, {tls_cipher} AS cipher, {client} AS client
  FROM {t}
  WHERE {where}
    AND {tls_proto} IS NOT NULL
), p AS (
  SELECT 1 AS ord, 'TLS 1.2 or newer' AS policy, proto ` + oldTLS + ` AS fails, client FROM r
  UNION ALL
  SELECT 2, 'TLS 1.2+ with forward secrecy and GCM/ChaCha20 only', NOT coalesce(` + strictTLS + `, false), client FROM r
  UNION ALL
  SELECT 3, 'TLS 1.3 only', proto IS DISTINCT FROM 'TLSv1.3', client FROM r
)
SELECT policy, count(*) FILTER (WHERE fails) AS would_fail,
       round(100.0 * count(*) FILTER (WHERE fails) / count(*), 2) AS "share %",
       count(DISTINCT client) FILTER (WHERE fails) AS clients
FROM p
GROUP BY ord, policy
ORDER BY ord`

var tlsClientsSQL = `SELECT CAST({client} AS VARCHAR) AS client_ip, count(*) AS requests,
       string_agg(DISTINCT {tls_proto}, ', ' ORDER BY {tls_proto}) AS tls_version,
       mode({tls_cipher} ORDER BY {tls_cipher}) AS cipher,
       mode({ua} ORDER BY {ua}) AS user_agent,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where}
  AND {tls_proto} ` + oldTLS + `
GROUP BY 1
ORDER BY requests DESC, client_ip
LIMIT 20`

// condsSQL joins filter conditions, or is true when there are none.
func condsSQL(conds []string) string {
	if len(conds) == 0 {
		return "true"
	}
	return strings.Join(conds, "\n    AND ")
}

const (
	// baselineDays: how many earlier days the normal range is drawn from;
	// a bucket needs minBaselineDays of them with logs at that time.
	baselineDays    = 7
	minBaselineDays = 3
	maxBaselineSpan = 48 * time.Hour
)

// baselineSQL is the normal range for each bucket of the series: the
// lowest and highest requests, 5xx rate and p95 at the same time of day on
// each of the previous baselineDays days that has logs then. Each earlier
// day is moved forward onto the range (a whole number of days keeps the
// buckets aligned), and a day without a request in a bucket counts as 0.
var baselineSQL = fmt.Sprintf(`WITH hist AS (
  SELECT time_bucket({interval}, time + to_days(CAST(d.k AS INTEGER))) AS bucket, d.k,
         count(*) AS requests,
         count(*) FILTER (WHERE {status} >= 500) AS s5xx,
         quantile_cont({lat}, 0.95) FILTER (WHERE {ok}) AS p95
  FROM {t} JOIN range(1, %[1]d) d(k)
    ON time >= {from} - to_days(CAST(d.k AS INTEGER)) AND time < {to} - to_days(CAST(d.k AS INTEGER))
  WHERE time >= {from} - INTERVAL %[2]d DAY AND time < {to} - INTERVAL 1 DAY
    AND {conds}
  GROUP BY 1, 2
), `, baselineDays+1, baselineDays) + baselineRest

// baselineRest is the normal range after its hist: the grid of buckets
// and days, and the lows and highs.
var baselineRest = fmt.Sprintf(`grid AS (
  SELECT b.generate_series AS bucket, d.k
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval}) b, range(1, %[1]d) d(k)
  WHERE b.generate_series - to_days(CAST(d.k AS INTEGER)) >= {data_from}
    AND b.generate_series + {interval} - to_days(CAST(d.k AS INTEGER)) <= {data_to}
), g AS (
  SELECT grid.bucket, coalesce(h.requests, 0) AS requests,
         CASE WHEN h.requests > 0 THEN 100.0 * h.s5xx / h.requests END AS r5, h.p95
  FROM grid LEFT JOIN hist h ON h.bucket = grid.bucket AND h.k = grid.k
)
SELECT bucket, count(*) AS days,
       min(requests) AS req_lo, median(requests) AS req_mid, max(requests) AS req_hi,
       min(r5) AS r5_lo, max(r5) AS r5_hi,
       min(p95) AS p95_lo, max(p95) AS p95_hi
FROM g
GROUP BY bucket
HAVING count(*) >= %[3]d
ORDER BY bucket`, baselineDays+1, baselineDays, minBaselineDays)

// ErrNoDashboard means no table has HTTP logs to chart.
var ErrNoDashboard = errors.New("the dashboard charts HTTP logs (" + logformat.HTTPLogs + "), " + boardLogs + ": use SQL for these")

// bucketSizes are the chart resolutions, smallest first.
var bucketSizes = []int{60, 300, 600, 900, 1800, 3600, 10800, 21600, 43200, 86400}

// heatBucketFor picks the smallest bucket that keeps the target heatmap to
// about 60 columns.
func heatBucketFor(span time.Duration) int {
	for _, b := range bucketSizes {
		if span <= time.Duration(b)*60*time.Second {
			return b
		}
	}
	return bucketSizes[len(bucketSizes)-1]
}

// bucketFor picks the smallest bucket that keeps a chart to ~180 bars.
func bucketFor(span time.Duration) int {
	for _, b := range bucketSizes {
		if span <= time.Duration(b)*180*time.Second {
			return b
		}
	}
	return bucketSizes[len(bucketSizes)-1]
}

const dashTimeLayout = "2006-01-02 15:04:05.999999"

func tsLiteral(t time.Time) string {
	return "TIMESTAMP " + alb.SQLString(t.UTC().Format(dashTimeLayout))
}

// ParseTime reads the times the UI sends: RFC 3339, or a bare UTC
// timestamp with a space or a T.
// Times outside 1970-2200 are refused, which keeps a range from a link to
// a size the charts' buckets can be worked out for.
func ParseTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04Z07:00", "2006-01-02T15:04:05.999999", dashTimeLayout, "2006-01-02T15:04", "2006-01-02"} {
		if t, err := time.Parse(l, s); err == nil {
			if t.Before(minDashTime) || !t.Before(maxDashTime) {
				return time.Time{}, fmt.Errorf("the time %q is not between 1970 and 2200", s)
			}
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot read the time %q", s)
}

var (
	minDashTime = time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)
	maxDashTime = time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)
)

// checkText refuses a value from a request with a control character in
// it, which no log field to match holds and a NUL cuts short in places.
func checkText(what, s string) error {
	if len(s) > 4096 {
		return fmt.Errorf("the %s is too long", what)
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return fmt.Errorf("the %s has a control character or invalid UTF-8 in it", what)
		}
	}
	return nil
}

func (f DashboardFilter) check() error {
	for _, v := range []struct{ what, s string }{
		{"load balancer", f.Group}, {"path", f.Path}, {"target", f.Target}, {"client", f.ClientIP},
		{"user agent", f.UserAgent}, {"kind-of-client", f.UAKind}, {"status", f.Status}, {"country", f.Country}, {"network", f.ASN}, {"TLS version", f.TLS},
		{"source", f.Source}, {"response-time", f.Latency}, {"listed", f.Listed},
		{"action", f.Action}, {"rule", f.Rule}, {"label", f.Label}, {"host", f.Host}, {"destination", f.Dest},
		{"port", f.Port}, {"protocol", f.Protocol}, {"network interface", f.Interface},
		{"domain", f.Domain}, {"response code", f.Rcode}, {"record type", f.QType}, {"listener", f.Listener},
		{"service", f.Service}, {"API call", f.Event}, {"caller", f.Actor}, {"region", f.Region}, {"error", f.Error},
		{"level", f.Level}, {"function", f.Function}, {"log stream", f.Stream}, {"message", f.Pattern}, {"request ID", f.Request},
		{"target group", f.TargetGroup}, {"load balancer node", f.Node}, {"attachment", f.Attachment}, {"VPC", f.VPC},
		{"tag", f.Tag}, {"next hop", f.NextHop}, {"cluster", f.Cluster}, {"namespace", f.Namespace}, {"pod", f.Pod}, {"TLS fingerprint", f.Fingerprint}, {"resource", f.Resource}, {"kind", f.Kind}, {"product", f.Product},
	} {
		if err := checkText(v.what+" filter", v.s); err != nil {
			return err
		}
	}
	return nil
}

// pathPattern groups request paths, with numeric segments as {n} and UUIDs
// as {uuid}, so /orders/123 and /orders/456 count as one path.
func pathPattern(path string) string {
	return `regexp_replace(regexp_replace(regexp_replace(` +
		`coalesce(` + path + `, ''), ` +
		`'/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(/|$)', '/{uuid}\1', 'g'), ` +
		`'/[0-9]+(/|$)', '/{n}\1', 'g'), '/[0-9]+(/|$)', '/{n}\1', 'g')`
}

// quote writes a filter's value into SQL as a literal, for SQL that is
// shown and can be run again from the SQL view.
func quote(v string) string { return alb.SQLString(v) }

// sqlArgs collects filter values bound as parameters, for SQL that only
// runs here: bind keeps the value and writes its placeholder, so the
// values line up with the placeholders in the order the SQL names them.
type sqlArgs []any

func (a *sqlArgs) bind(v string) string {
	*a = append(*a, v)
	return "?"
}

// where turns f into conditions on table, each value written by lit:
// quote, or a sqlArgs' bind.
func (f DashboardFilter) where(d *logformat.Dash, table string, geo, routed bool, lit func(string) string) ([]string, error) {
	if err := f.boardOnly(); err != nil {
		return nil, err
	}
	var w []string
	for _, g := range []struct{ fn, v string }{{"geo_country", f.Country}, {"geo_asn", f.ASN}} {
		if g.v == "" {
			continue
		}
		if !geo {
			return nil, ErrNoGeoIP
		}
		c, err := geoWhere(f.valuesIn(table), d.Client, g.fn, g.v, lit)
		if err != nil {
			return nil, err
		}
		w = append(w, c)
	}
	if f.Group != "" {
		w = append(w, d.Group+" = "+lit(f.Group))
	}
	if f.Path != "" {
		w = append(w, groupPath(d.Path, routed)+" = "+lit(f.Path))
	}
	if f.Target != "" {
		w = append(w, d.Target+" = "+lit(f.Target))
	}
	if f.ClientIP != "" {
		w = append(w, clientWhere(f.valuesIn(table), d.Client, f.ClientIP, lit))
	}
	if f.UserAgent != "" {
		w = append(w, "coalesce("+d.UserAgent+", '') = "+lit(f.UserAgent))
	}
	if f.UAKind != "" {
		c, err := uaKindWhere(f.valuesIn(table), d.UserAgent, f.UAKind, lit)
		if err != nil {
			return nil, err
		}
		w = append(w, c)
	}
	if f.TLS != "" {
		cond, ok := tlsVersions[f.TLS]
		switch {
		case d.TLSProtocol == "":
			return nil, errors.New("these logs don't record TLS versions, so they can't be filtered by one")
		case !ok:
			return nil, fmt.Errorf("TLS filter %q: use SSLv3, TLSv1, TLSv1.1, TLSv1.2, TLSv1.3 or none", f.TLS)
		}
		w = append(w, tlsExpr(d.TLSProtocol)+" "+cond)
		if d.TLSKnown != "" {
			w = append(w, "coalesce("+d.TLSKnown+", false)")
		}
	}
	if f.Fingerprint != "" {
		if d.Fingerprints == "" {
			return nil, errors.New("the TLS fingerprint filter is for AWS WAF's logs and Cloudflare's: these don't have them")
		}
		w = append(w, anyOf(f.Fingerprint, d.Fingerprints, lit))
	}
	if f.Latency != "" {
		lo, hi, hasLo, hasHi, err := latencyRange(f.Latency)
		if err != nil {
			return nil, err
		}
		lat := "(" + d.Latency + ")"
		if hasLo {
			w = append(w, lat+" >= "+strconv.FormatFloat(lo, 'f', -1, 64))
		} else {
			w = append(w, lat+" >= 0")
		}
		if hasHi {
			w = append(w, lat+" < "+strconv.FormatFloat(hi, 'f', -1, 64))
		}
	}
	switch s := strings.ToLower(strings.TrimSpace(f.Status)); {
	case s == "":
	case len(s) == 3 && s[1:] == "xx" && s[0] >= '1' && s[0] <= '5':
		lo := int(s[0]-'0') * 100
		w = append(w, fmt.Sprintf("%s BETWEEN %d AND %d", d.Status, lo, lo+99))
	default:
		n, err := strconv.Atoi(s)
		if err != nil || n < 100 || n > 999 {
			return nil, fmt.Errorf("status filter %q: use a code such as 502, or 4xx / 5xx", f.Status)
		}
		w = append(w, fmt.Sprintf("%s = %d", d.Status, n))
	}
	return w, nil
}

// snake turns a label into a column name: "Edge location" -> edge_location.
func snake(s string) string {
	return strings.NewReplacer(" ", "_", "-", "_").Replace(strings.ToLower(s))
}

// dashScope is what a dashboard request picks: the table, the range and
// the filters as SQL conditions on the table.
type dashScope struct {
	tbl              *tableSet
	spec             *logformat.Dash // nil for a board
	board            *boardSpec      // nil for HTTP logs
	dataFrom, dataTo time.Time       // the table's first and last time (exclusive)
	from, to         time.Time
	conds            []string        // the filters, their values quoted
	filter           DashboardFilter // the filters, labels turned back into values
	charted          []string        // every table the dashboard can chart
}

// dashRange works out req's range on table t: its first and last times
// (the last exclusive), and the range's start and end.
func (e *Engine) dashRange(ctx context.Context, t string, req DashboardRequest) (dataFrom, dataTo, from, to time.Time, err error) {
	var z time.Time
	var minT, maxT *time.Time
	if err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t).Scan(&minT, &maxT); err != nil {
		return z, z, z, z, err
	}
	if minT == nil || maxT == nil {
		return z, z, z, z, errors.New("no log lines with a time to chart")
	}
	dataFrom = minT.UTC().Truncate(time.Second)
	dataTo = maxT.UTC().Truncate(time.Second).Add(time.Second) // exclusive

	from, to = dataTo.Add(-24*time.Hour), dataTo
	if from.Before(dataFrom) {
		from = dataFrom
	}
	switch {
	case req.Last < 0:
		from = dataFrom
	case req.Last > 0:
		// More than the years there are times for is all of it.
		if req.Last >= int(maxDashTime.Sub(minDashTime)/time.Second) {
			from = dataFrom
		} else {
			from = dataTo.Add(-time.Duration(req.Last) * time.Second)
		}
	}
	if req.Last == 0 && req.From != "" {
		if from, err = ParseTime(req.From); err != nil {
			return z, z, z, z, err
		}
	}
	if req.Last == 0 && req.To != "" {
		if to, err = ParseTime(req.To); err != nil {
			return z, z, z, z, err
		}
	}
	if !to.After(from) {
		return z, z, z, z, errors.New("the end of the time range must come after its start")
	}
	return dataFrom, dataTo, from, to, nil
}

// scope works out req's table, range and filters.
func (e *Engine) scope(ctx context.Context, req DashboardRequest) (*dashScope, error) {
	var tbl, firstBoard *tableSet
	var charted []string
	for _, t := range e.tablesNow() {
		if t.format.Dash == nil && boards[t.format.Name] == nil {
			continue
		}
		charted = append(charted, t.name)
		// With no table named, HTTP logs come first (NLB logs are listed
		// before Classic ELB and CloudFront), then the boards.
		if tbl == nil && (req.Table == "" && t.format.Dash != nil || req.Table != "" && strings.EqualFold(req.Table, t.name)) {
			tbl = t
		}
		if firstBoard == nil && t.format.Dash == nil {
			firstBoard = t
		}
	}
	if tbl == nil && req.Table == "" {
		tbl = firstBoard
	}
	if tbl == nil {
		if req.Table != "" && len(charted) > 0 {
			return nil, fmt.Errorf("the dashboard cannot chart %q: pick one of %s", req.Table, strings.Join(charted, ", "))
		}
		return nil, ErrNoDashboard
	}
	spec := tbl.format.Dash
	var board *boardSpec
	if spec == nil {
		board = boards[tbl.format.Name]
	}
	t := tbl.name
	dataFrom, dataTo, from, to, err := e.dashRange(ctx, t, req)
	if err != nil {
		return nil, err
	}
	if err := req.Filter.check(); err != nil {
		return nil, err
	}
	f, err := e.unlabel(ctx, t, spec, board, from, to, req.Filter)
	if err != nil {
		return nil, err
	}
	conds, err := e.filterConds(spec, board, t, f, quote)
	if err != nil {
		return nil, err
	}
	return &dashScope{tbl: tbl, spec: spec, board: board, dataFrom: dataFrom, dataTo: dataTo, from: from, to: to, conds: conds, filter: f, charted: charted}, nil
}

// filterConds is f as conditions on table t, a board's (board) or HTTP
// logs' (spec), each value written by lit.
func (e *Engine) filterConds(spec *logformat.Dash, board *boardSpec, t string, f DashboardFilter, lit func(string) string) ([]string, error) {
	if board == nil {
		return e.httpConds(spec, t, f, lit)
	}
	f.perRow = e.opts.Lazy
	conds, err := board.where(f, t, e.geoDB() != nil, e.opts.Routes != nil, lit)
	if err != nil {
		return nil, e.noAddresses(err)
	}
	if conds, err = e.listedCond(conds, t, board.client, f.Listed); err != nil {
		return nil, err
	}
	return e.sourceCond(conds, f.Source, lit)
}

// httpConds is f as conditions on HTTP logs' table t, each value written
// by lit. The scope's are quoted; SQL that runs here alone can bind them
// instead.
func (e *Engine) httpConds(spec *logformat.Dash, t string, f DashboardFilter, lit func(string) string) ([]string, error) {
	f.perRow = e.opts.Lazy
	conds, err := f.where(spec, t, e.geoDB() != nil, e.opts.Routes != nil, lit)
	if err != nil {
		return nil, e.noAddresses(err)
	}
	if conds, err = e.listedCond(conds, t, spec.Client, f.Listed); err != nil {
		return nil, err
	}
	return e.sourceCond(conds, f.Source, lit)
}

// sourceCond adds the source filter, if any, to conds.
func (e *Engine) sourceCond(conds []string, source string, lit func(string) string) ([]string, error) {
	if source == "" {
		return conds, nil
	}
	c, err := e.sourceWhere(source, lit)
	if err != nil {
		return nil, err
	}
	return append(conds, c), nil
}

// Dashboard runs the incident view's queries for one table and time range.
func (e *Engine) Dashboard(ctx context.Context, req DashboardRequest) (*Dashboard, error) {
	return e.dashboard(ctx, req, nil)
}

// PanelUpdate is a list panel a stream sends after the dashboard: its SQL
// and result, or why it failed.
type PanelUpdate struct {
	Name   string  `json:"panel"`
	SQL    string  `json:"sql,omitempty"`
	Result *Result `json:"result,omitempty"`
	Approx bool    `json:"approx,omitempty"`
	Note   string  `json:"note,omitempty"`
	Error  string  `json:"error,omitempty"`
}

// listPanels are the dashboard's lists, in the order the page shows them.
// A stream sends them after the figures and charts.
var listPanels = []string{"changes", "app_errors", "errors", "paths", "targets", "slow_paths", "time_paths", "new_paths",
	"clients", "countries", "networks", "listed", "ua_kinds", "user_agents", "allowlisted", "suspects", "offenders", "got_in", "smuggling", "traps", "together", "walks", "bulk", "steady", "abroad", "attacks", "logins", "mistaken", "fingerprints", "url_secrets",
	"tls", "tls_policy", "tls_clients", "requests"}

// listWorkers: how many lists a stream runs at once. Each query uses every
// core already, so more at once would only finish them all later.
const listWorkers = 2

// lazyWorkers: how many of a dashboard's queries run at once with Lazy. Each
// one reads and parses the files itself, once for every time it names the
// table, and holds a buffer for each: all of them together can run into
// DuckDB's memory limit on a few small files. One that names it more than
// lazyReads times runs alone.
const (
	lazyWorkers = 2
	lazyReads   = 6
)

// lazySlots limits how many queries run at once with Lazy. nil has no limit.
type lazySlots struct {
	sem    *semaphore.Weighted
	tables *regexp.Regexp // the names of the tables
}

func (e *Engine) newLazySlots() *lazySlots {
	if !e.opts.Lazy {
		return nil
	}
	var names []string
	for _, t := range e.tablesNow() {
		names = append(names, regexp.QuoteMeta(t.name))
	}
	return &lazySlots{semaphore.NewWeighted(lazyWorkers), regexp.MustCompile(`\b(` + strings.Join(names, "|") + `)\b`)}
}

// take waits until query can run, and returns what to call when it has.
func (s *lazySlots) take(query string) (done func()) {
	if s == nil {
		return func() {}
	}
	n := int64(1)
	if len(s.tables.FindAllStringIndex(query, lazyReads+1)) > lazyReads {
		n = lazyWorkers
	}
	// Never fails, as it has no end and n is no more than there are. What
	// holds the slots ends with the dashboard's context, and so does query.
	_ = s.sem.Acquire(context.Background(), n)
	return func() { s.sem.Release(n) }
}

// queryGroup runs a dashboard's queries together: all at once, or with Lazy
// as lazySlots has it.
type queryGroup struct {
	wg    sync.WaitGroup
	slots *lazySlots
}

func (e *Engine) newQueryGroup() *queryGroup { return &queryGroup{slots: e.newLazySlots()} }

// Go runs f, which runs nothing heavy.
func (g *queryGroup) Go(f func()) { g.GoQuery("", f) }

// GoQuery runs f, which runs query.
func (g *queryGroup) GoQuery(query string, f func()) {
	g.wg.Go(func() {
		defer g.slots.take(query)()
		f()
	})
}

func (g *queryGroup) Wait() { g.wg.Wait() }

// dashStream is where DashboardStream sends what it has.
type dashStream struct {
	first func(*Dashboard) error
	late  func(PanelUpdate) error
}

// DashboardStream is Dashboard for a page that draws as it goes. first
// gets the dashboard once its figures, charts and markers are in, with
// Pending naming the list panels still to come; late then gets each of
// those as it is done, in about that order. A list panel that fails comes
// with its error, and the rest go on. The error returned is the
// dashboard's, before first is called; or the first one first or late
// returns; or ErrCancelled.
func (e *Engine) DashboardStream(ctx context.Context, req DashboardRequest, first func(*Dashboard) error, late func(PanelUpdate) error) error {
	_, err := e.dashboard(ctx, req, &dashStream{first, late})
	return err
}

// httpSeriesSQL is the charts' series: per bucket of the range, the
// requests by status and the response-time percentiles. {shift} moves
// the rows' times onto the range, for side by side.
const httpSeriesSQL = `WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval})
), agg AS (
  SELECT time_bucket({interval}, time{shift}) AS bucket,
         count(*) AS requests,
         count(*) FILTER (WHERE {status} < 300) AS s2xx,
         count(*) FILTER (WHERE {status} BETWEEN 300 AND 399) AS s3xx,
         count(*) FILTER (WHERE {status} BETWEEN 400 AND 499) AS s4xx,
         count(*) FILTER (WHERE {status} >= 500) AS s5xx,
         count(*) FILTER (WHERE {own}) AS own_5xx,
         quantile_cont({lat}, 0.50) FILTER (WHERE {ok}) AS p50,
         quantile_cont({lat}, 0.95) FILTER (WHERE {ok}) AS p95,
         quantile_cont({lat}, 0.99) FILTER (WHERE {ok}) AS p99{phase_aggs}
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
SELECT bucket, coalesce(requests, 0) AS requests, coalesce(s2xx, 0) AS s2xx,
       coalesce(s3xx, 0) AS s3xx, coalesce(s4xx, 0) AS s4xx, coalesce(s5xx, 0) AS s5xx,
       coalesce(own_5xx, 0) AS own_5xx, p50, p95, p99{phase_cols}
FROM buckets LEFT JOIN agg USING (bucket)
ORDER BY bucket`

// dashboard is Dashboard, or with stream, DashboardStream.
func (e *Engine) dashboard(ctx context.Context, req DashboardRequest, stream *dashStream) (*Dashboard, error) {
	started := time.Now()
	e.refreshClosings(ctx, false)
	sc, err := e.scope(ctx, req)
	if err != nil {
		return nil, err
	}
	if sc.board != nil {
		d, err := e.board(ctx, sc, req, started)
		if err == nil && stream != nil {
			err = stream.first(d)
		}
		return d, err
	}
	tbl, spec, t := sc.tbl, sc.spec, sc.tbl.name
	dataFrom, dataTo, from, to, conds := sc.dataFrom, sc.dataTo, sc.from, sc.to, sc.conds
	span := to.Sub(from)
	bucket := bucketFor(span)
	heatBucket := heatBucketFor(span)
	geo := e.geoDB() != nil

	inRange := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))
	where := strings.Join(append([]string{inRange}, conds...), "\n  AND ")
	heatFrom := from.Truncate(time.Minute)
	// Per-minute summaries answer the long ranges of big tables, when the
	// filters are ones they keep.
	summed := e.hasRollup(t) && rollupFilter(req.Filter)
	useRollup := summed && span > rollupLongRange
	// The range and the period it is compared with, as long, for the "vs
	// before" figures and the "what changed" panel. They never overlap, so
	// {cur} tells them apart.
	cmpMode, cmpFrom, cmpNote, err := comparison(req.Compare, from, to)
	if err != nil {
		return nil, err
	}
	cmpTo := cmpFrom.Add(span)
	side, err := e.side(sc, req.Side, cmpFrom, cmpTo)
	if err != nil {
		return nil, err
	}
	both := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(cmpFrom), tsLiteral(to))
	if cmpTo != from {
		both = fmt.Sprintf("(%s OR (time >= %s AND time < %s))", inRange, tsLiteral(cmpFrom), tsLiteral(cmpTo))
	}
	prevWhere := strings.Join(append([]string{both}, conds...), "\n  AND ")
	prevOnly := strings.Join(append([]string{fmt.Sprintf("time >= %s AND time < %s", tsLiteral(cmpFrom), tsLiteral(cmpTo))}, conds...), "\n  AND ")

	// Placeholders in the queries below, filled from the format's mapping.
	own := "false" // the front end answered 5xx itself
	if spec.Upstream != "" {
		own = fmt.Sprintf("%s >= 500 AND %s IS NULL", spec.Status, spec.Upstream)
	}
	targetCol := snake(spec.Labels.Target)
	targetCols := `count(*) FILTER (WHERE {status} >= 500) AS "5xx",
       count(*) FILTER (WHERE {status} BETWEEN 400 AND 499) AS "4xx"`
	targetOrder := `"5xx" DESC`
	errorCols, errorOrder := "", "status"
	if spec.Upstream != "" {
		targetCols = fmt.Sprintf(`count(*) FILTER (WHERE {upstream} >= 500) AS %s_5xx,
       count(*) FILTER (WHERE {own}) AS lb_5xx`, targetCol)
		targetOrder = targetCol + "_5xx + lb_5xx DESC"
		errorCols += "\n       coalesce(CAST({upstream} AS VARCHAR), '-') AS " + targetCol + "_status,"
		errorOrder += ", " + targetCol + "_status"
	}
	if spec.Detail != "" {
		errorCols += "\n       coalesce({detail}, '') AS " + snake(spec.Labels.Detail) + ","
		errorOrder += ", " + snake(spec.Labels.Detail)
	}
	// Where the time goes: each part's average in the series, and per path.
	var phaseNames, phaseAggs, phaseCols, phaseExprs, phaseOK, phaseAvgs []string
	for i, ph := range spec.Phases {
		phaseNames = append(phaseNames, ph.Name)
		phaseExprs = append(phaseExprs, fmt.Sprintf("(%s) AS p%d", ph.SQL, i))
		phaseOK = append(phaseOK, fmt.Sprintf("(%s) >= 0", ph.SQL))
		phaseAvgs = append(phaseAvgs, fmt.Sprintf("round(1000 * avg(p%d)) AS %s_ms", i, ph.Col))
	}
	if len(spec.Phases) > 0 {
		ok := strings.Join(phaseOK, " AND ")
		for i, ph := range spec.Phases {
			phaseAggs = append(phaseAggs, fmt.Sprintf(",\n         avg(%s) FILTER (WHERE %s) AS ph%d", ph.SQL, ok, i))
			phaseCols = append(phaseCols, fmt.Sprintf(", ph%d", i))
		}
	}
	// Three passes, so a filter value (filled last) is never read as a
	// placeholder.
	parts := strings.NewReplacer("{target_cols}", targetCols, "{target_order}", targetOrder, "{error_cols}", errorCols, "{error_order}", errorOrder,
		"{phase_aggs}", strings.Join(phaseAggs, ""), "{phase_cols}", strings.Join(phaseCols, ""))
	// fillFor fills in the rows: the range's, or side by side's.
	fillFor := func(where string, conds []string, f DashboardFilter, shift string) *strings.Replacer {
		return strings.NewReplacer(
			"{t}", t, "{where}", where, "{prev_where}", prevWhere, "{in_range}", inRange,
			"{cur}", "("+inRange+")",
			"{interval}", fmt.Sprintf("INTERVAL '%d seconds'", bucket),
			"{heat_interval}", fmt.Sprintf("INTERVAL '%d seconds'", heatBucket),
			"{from}", tsLiteral(from), "{to}", tsLiteral(to),
			"{conds}", condsSQL(conds),
			"{data_from}", tsLiteral(dataFrom), "{data_to}", tsLiteral(dataTo),
			"{heat_from}", tsLiteral(heatFrom),
			"{rconds}", condsSQL(rollupConds(f)), "{prev_only}", prevOnly,
			"{shift}", shift,
		)
	}
	fill := fillFor(where, conds, req.Filter, "")
	fields := strings.NewReplacer(
		"{status}", spec.Status, "{upstream}", spec.Upstream, "{own}", own,
		"{lat}", spec.Latency, "{ok}", "("+spec.Latency+") >= 0",
		"{path}", e.pathSQL(spec.Path), "{target}", spec.Target, "{target_col}", targetCol,
		"{client}", spec.Client, "{ua}", spec.UserAgent, "{bytes}", spec.Bytes,
		"{group}", spec.Group, "{detail}", spec.Detail, "{raw_path}", spec.Path, "{shown}", e.notHidden(spec.Path),
		"{url}", urlSQL(tbl.format.Trace, spec),
	)
	q := func(s string) string { return fill.Replace(fields.Replace(parts.Replace(s))) }

	queries := map[string]string{
		"totals": q(`SELECT
  count(*) FILTER (WHERE {cur}) AS requests,
  count(*) FILTER (WHERE {cur} AND {status} BETWEEN 400 AND 499) AS s4xx,
  count(*) FILTER (WHERE {cur} AND {status} >= 500) AS s5xx,
  count(*) FILTER (WHERE {cur} AND {own}) AS own_5xx,
  quantile_cont({lat}, 0.50) FILTER (WHERE {cur} AND {ok}) AS p50,
  quantile_cont({lat}, 0.95) FILTER (WHERE {cur} AND {ok}) AS p95,
  quantile_cont({lat}, 0.99) FILTER (WHERE {cur} AND {ok}) AS p99,
  sum({bytes}) FILTER (WHERE {cur}) AS sent_bytes,
  count(DISTINCT {client}) FILTER (WHERE {cur}) AS clients,
  count(*) FILTER (WHERE NOT ({cur})) AS prev_requests,
  count(*) FILTER (WHERE NOT ({cur}) AND {status} BETWEEN 400 AND 499) AS prev_s4xx,
  count(*) FILTER (WHERE NOT ({cur}) AND {status} >= 500) AS prev_s5xx,
  quantile_cont({lat}, 0.95) FILTER (WHERE NOT ({cur}) AND {ok}) AS prev_p95,
  quantile_cont({lat}, 0.99) FILTER (WHERE NOT ({cur}) AND {ok}) AS prev_p99,
  count(DISTINCT {client}) FILTER (WHERE NOT ({cur})) AS prev_clients
FROM {t}
WHERE {prev_where}`),

		"series": q(httpSeriesSQL),

		"errors": q(`SELECT {status} AS status,{error_cols}
       count(*) AS requests,
       strftime(min(time), '%b %d %H:%M:%S') AS first_seen,
       strftime(max(time), '%b %d %H:%M:%S') AS last_seen
FROM {t}
WHERE {where}
  AND {status} >= 400
GROUP BY ALL
ORDER BY requests DESC, {error_order}
LIMIT 10`),

		"paths": q(`SELECT {path} AS path,
       count(*) AS requests,
       count(*) FILTER (WHERE {status} >= 500) AS "5xx",
       count(*) FILTER (WHERE {status} BETWEEN 400 AND 499) AS "4xx",
       round(100.0 * count(*) FILTER (WHERE {status} >= 500) / count(*), 2) AS "5xx %",
       round(quantile_cont({lat}, 0.95) FILTER (WHERE {ok}), 3) AS p95_s
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY "5xx" DESC, "4xx" DESC, requests DESC, path
LIMIT 10`),

		"slow_paths": q(`SELECT {path} AS path,
       count(*) AS requests,
       round(quantile_cont({lat}, 0.50), 3) AS p50_s,
       round(quantile_cont({lat}, 0.95), 3) AS p95_s,
       round(quantile_cont({lat}, 0.99), 3) AS p99_s
FROM {t}
WHERE {where}
  AND {ok}
GROUP BY 1
HAVING count(*) >= 5
ORDER BY p95_s DESC, path
LIMIT 10`),

		"targets": q(`SELECT {target} AS {target_col},
       count(*) AS requests,
       {target_cols},
       round(quantile_cont({lat}, 0.95) FILTER (WHERE {ok}), 3) AS p95_s
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY {target_order}, requests DESC, {target_col}
LIMIT 10`),

		// Each user agent read once (ua-parser's rules, bundled).
		"user_agents": q(`SELECT user_agent, ua_kind(user_agent) AS kind, ` + uaSoftware("user_agent") + ` AS software,
       requests, clients, "4xx", "5xx"
FROM (
  SELECT coalesce({ua}, '') AS user_agent,
         count(*) AS requests,
         count(DISTINCT {client}) AS clients,
         count(*) FILTER (WHERE {status} BETWEEN 400 AND 499) AS "4xx",
         count(*) FILTER (WHERE {status} >= 500) AS "5xx"
  FROM {t}
  WHERE {where}
  GROUP BY 1
  ORDER BY requests DESC, user_agent
  LIMIT 10
)
ORDER BY requests DESC, user_agent`),

		// Requests by kind of client: browsers, phones, bots, scripts. Each
		// user agent is read once; the families are each kind's busiest.
		"ua_kinds": q(`WITH per AS (
  SELECT coalesce({ua}, '') AS ua, {client} AS client,
         count(*) AS n,
         count(*) FILTER (WHERE {status} BETWEEN 400 AND 499) AS n4,
         count(*) FILTER (WHERE {status} >= 500) AS n5
  FROM {t}
  WHERE {where}
  GROUP BY 1, 2
), k AS (
  SELECT ua, ua_kind(ua) AS kind, ` + uaName("ua") + ` AS family
  FROM (SELECT DISTINCT ua FROM per)
), fam AS (
  SELECT kind, family, sum(n) AS n,
         row_number() OVER (PARTITION BY kind ORDER BY sum(n) DESC, family) AS rank
  FROM per JOIN k USING (ua)
  WHERE family IS NOT NULL
  GROUP BY 1, 2
), top AS (
  SELECT kind, string_agg(family, ', ' ORDER BY n DESC, family) AS busiest
  FROM fam
  WHERE rank <= 3
  GROUP BY 1
)
SELECT kind AS ua_kind, any_value(busiest) AS busiest,
       sum(n) AS requests,
       count(DISTINCT client) AS clients,
       sum(n4) AS "4xx",
       sum(n5) AS "5xx"
FROM per JOIN k USING (ua) LEFT JOIN top USING (kind)
GROUP BY 1
ORDER BY requests DESC, ua_kind`),

		// Every load balancer (bucket, distribution) in range, unfiltered, for the picker.
		"groups": q(`SELECT {group} AS grp, count(*) AS requests
FROM {t}
WHERE {in_range} AND {group} IS NOT NULL
GROUP BY 1
ORDER BY requests DESC, grp
LIMIT 50`),
	}

	// The busiest clients, with where they are (GeoIP) and whose cloud
	// they are in (the cloud lists): each looked up once.
	clientCols := ""
	if geo {
		clientCols += `,
       geo_country(client_ip) AS country, geo_org(client_ip) AS network`
	}
	if e.clouds() {
		clientCols += `,
       ip_cloud(client_ip) AS cloud`
	}
	if l := e.listedSQL("client_ip"); l != "" {
		clientCols += ",\n       " + l + " AS listed"
	}
	queries["clients"] = q(`SELECT client_ip, requests, "share %", "4xx", "5xx"` + clientCols + `
FROM (
  SELECT CAST({client} AS VARCHAR) AS client_ip,
         count(*) AS requests,
         round(100.0 * count(*) / sum(count(*)) OVER (), 2) AS "share %",
         count(*) FILTER (WHERE {status} BETWEEN 400 AND 499) AS "4xx",
         count(*) FILTER (WHERE {status} >= 500) AS "5xx"
  FROM {t}
  WHERE {where}
  GROUP BY 1
  ORDER BY requests DESC, client_ip
  LIMIT 10
)
ORDER BY requests DESC, client_ip`)
	// Where the clients are, by GeoIP: each client looked up once.
	if geo {
		byClient := `WITH c AS (
  SELECT CAST({client} AS VARCHAR) AS ip,
         count(*) AS n,
         count(*) FILTER (WHERE {status} BETWEEN 400 AND 499) AS n4,
         count(*) FILTER (WHERE {status} >= 500) AS n5
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
`
		queries["countries"] = q(byClient + `SELECT coalesce(geo_country(ip), '-') AS country,
       coalesce(any_value(geo_country_name(ip)), 'unknown') AS name,
       sum(n) AS requests,
       count(*) AS clients,
       sum(n4) AS "4xx",
       sum(n5) AS "5xx"
FROM c
GROUP BY 1
ORDER BY requests DESC, country
LIMIT 10`)
		queries["networks"] = q(byClient + `SELECT coalesce('AS' || geo_asn(ip), '-') AS asn,
       coalesce(any_value(geo_org(ip)), 'unknown') AS network,
       sum(n) AS requests,
       count(*) AS clients,
       sum(n4) AS "4xx",
       sum(n5) AS "5xx"
FROM c
GROUP BY 1
ORDER BY requests DESC, asn
LIMIT 10`)
	}
	// Requests from Tor exits and known-bad addresses, with the lists.
	if l := e.listedPanelSQL(); l != "" {
		queries["listed"] = q(l)
	}

	so := e.suspectOpts(false, 15)
	so.show = req.ShowKnown
	// A secret in a URL has leaked whoever sent it, so every request
	// counts; the attacks of a known-good client (a pen tester) don't,
	// unless shown, as in the suspects.
	queries["url_secrets"] = q(urlSecretsSQL())
	known := so.allow
	if so.show {
		known = nil
	}
	queries["attacks"] = q(attacksSQL(known))
	queries["logins"] = q(loginsSQL(e.loginSQL(tbl), known))
	so.taking(e, tbl)
	queries["suspects"] = q(suspectsSQL(so))
	taking := e.takingOpts(tbl, known)
	if !e.opts.Lazy {
		queries["offenders"] = q(offendersSQL(taking, e.geoDB() != nil) + top(offendersOrder, takingLimit))
	}
	queries["got_in"] = q(gotInSQL(spec, e.loginSQL(tbl), taking))
	if smuggleSQL(spec) != "" {
		queries["smuggling"] = q(smugglingSQL(spec, taking) + top(smugglingOrder, takingLimit))
	}
	if l := mistakenLogOf(tbl); l != nil {
		queries["mistaken"] = q(e.mistakenPanel(l))
	}
	if l := printLogOf(tbl); l != nil {
		queries["fingerprints"] = q(e.fingerprintsPanel(l))
	}
	queries["walks"] = q(walksSQL(taking) + top(walksOrder, takingLimit))
	queries["bulk"] = q(bulkSQL(taking) + top(bulkOrder, takingLimit))
	queries["steady"] = q(steadySQL(taking) + top(steadyOrder, takingLimit))
	queries["together"] = q(groupsSQL(e.loginSQL(tbl), taking) + top(groupsOrder, takingLimit))
	if s := e.trapSQL(); s != "" {
		queries["traps"] = q(trapsSQL(s, taking) + top(trapsOrder, takingLimit))
	}
	if e.abroad() == nil {
		queries["abroad"] = q(abroadSQL(e.opts.Countries, gotSQL(spec), e.loginSQL(tbl), taking) + top(abroadOrder, takingLimit))
	}
	if so.allow != nil {
		queries["allowlisted"] = q(allowedSQL(so.allow))
	}
	// Errors by target over time: the busiest targets and the ones with the
	// most 5xx (12 at most), in buckets of about a 60th of the range.
	queries["target_heat"] = q(`WITH per AS (
  SELECT {target} AS target, count(*) AS n, count(*) FILTER (WHERE {status} >= 500) AS n5
  FROM {t}
  WHERE {where}
  GROUP BY 1
), top AS (
  (SELECT target FROM per ORDER BY n DESC, target LIMIT 8)
  UNION
  (SELECT target FROM per WHERE n5 > 0 ORDER BY n5 DESC, target LIMIT 4)
)
SELECT time_bucket({heat_interval}, time, {heat_from}) AS bucket, {target} AS {target_col},
       count(*) AS requests,
       count(*) FILTER (WHERE {status} >= 500) AS "5xx"
FROM {t}
WHERE {where}
  AND {target} IN (SELECT target FROM top)
GROUP BY 1, 2
ORDER BY 2, 1`)
	// How long requests took over time, in bands: what a p95 line hides,
	// such as two speeds of request, or many piling up at a timeout.
	queries["latency_heat"] = q(`SELECT time_bucket({heat_interval}, time, {heat_from}) AS bucket, ` + latencyBand("lat") + ` AS band,
       count(*) AS requests,
       count(*) FILTER (WHERE s >= 500) AS "5xx"
FROM (
  SELECT time, ({lat}) AS lat, {status} AS s
  FROM {t}
  WHERE {where}
    AND {ok}
)
GROUP BY 1, 2
ORDER BY 1, 2`)
	// The paths that take the most time, all told: where a slowdown costs
	// most, split into the parts of a request's time.
	if len(spec.Phases) > 0 {
		var sum []string
		for i := range spec.Phases {
			sum = append(sum, fmt.Sprintf("p%d", i))
		}
		total := strings.Join(sum, " + ")
		queries["time_paths"] = q(`WITH r AS (
  SELECT {path} AS path, ` + strings.Join(phaseExprs, ", ") + `
  FROM {t}
  WHERE {where}
    AND ` + strings.Join(phaseOK, " AND ") + `
)
SELECT path, count(*) AS requests,
       round(sum(` + total + `), 1) AS seconds,
       round(100.0 * sum(` + total + `) / sum(sum(` + total + `)) OVER (), 1) AS "share %",
       round(1000 * avg(` + total + `)) AS avg_ms,
       ` + strings.Join(phaseAvgs, ",\n       ") + `
FROM r
GROUP BY 1
ORDER BY seconds DESC, path
LIMIT 10`)
	}
	// The normal range: what the previous days looked like at the same time
	// of day, for ranges where a time of day means something.
	approxBand := false
	if bucket < 86400 && span <= maxBaselineSpan {
		if approxBand = summed; summed {
			// Eight days of the table: the summaries, at any range.
			queries["baseline"] = q("WITH " + rollupBaselineHist(t, from, to) + ", " + baselineRest)
		} else {
			queries["baseline"] = q(baselineSQL)
		}
	}
	// approx: the lists whose percentiles come from hourly summaries.
	approx := map[string]bool{}
	if useRollup {
		queries["totals"] = q(rollupTotalsSQL(t, spec, from, to, cmpFrom, cmpTo))
		queries["series"] = q(rollupSeriesSQL(t, spec, from, to))
		queries["latency_heat"] = q(rollupLatencyHeatSQL(t, from, to))
		if e.hasHourly(t) {
			for name, sql := range hourlyLists(t, spec, from, to) {
				queries[name] = q(sql)
				approx[name] = name != "time_paths"
			}
		}
	}
	// New paths: the range's paths that no earlier row (with the same
	// filters) went to, once there are earlier rows. The summaries hold
	// every hour's paths, so when the filters are ones they keep, the
	// earlier paths come from them.
	if from.After(dataFrom) {
		np := newPathsQuery{from: from, pathOf: e.pathSQL("p")}
		if summed && e.hasHourly(t) {
			np.hourly = hourlyTable(t)
		}
		queries["new_paths"] = q(newPathsSQL(spec, np))
	}
	// Side by side: the same series for the other period or group, its
	// times moved onto the range's buckets.
	if side != nil {
		sideFill := fillFor(side.where, side.conds, side.filter, side.shift)
		sq := func(s string) string { return sideFill.Replace(fields.Replace(parts.Replace(s))) }
		// The summaries' minutes land on whole buckets only when they move
		// by whole minutes.
		if useRollup && side.offset%time.Minute == 0 {
			queries["side_series"] = sq(rollupSeriesSQL(t, spec, side.from, side.to))
		} else {
			queries["side_series"] = sq(httpSeriesSQL)
		}
	}
	if spec.TLSProtocol != "" {
		reps := []string{"{tls_proto}", tlsExpr(spec.TLSProtocol), "{tls_cipher}", tlsExpr(spec.TLSCipher)}
		if spec.TLSKnown != "" {
			// Only the rows that say whether they were over TLS.
			reps = append(reps, "{where}", "{where} AND coalesce("+spec.TLSKnown+", false)")
		}
		tq := strings.NewReplacer(reps...)
		queries["tls"] = q(tq.Replace(tlsSQL))
		queries["tls_policy"] = q(tq.Replace(tlsPolicySQL))
		queries["tls_clients"] = q(tq.Replace(tlsClientsSQL))
	}
	if c := changesSQL(spec, req.Filter, geo, e.severalSources(), false); c != "" {
		queries["changes"] = q(c)
	}

	// What the applications logged about the requests that failed, when they
	// have an ID to find it by.
	if logs := e.logTable(); logs != nil && tbl.format.Trace != nil && tbl.format.Trace.ID != "" {
		queries["app_errors"] = q(appErrorsSQL(logs.name, tbl.format.Trace, failedClass(sc.filter), from, to))
	}

	// The newest requests, one by one, to open in the trace view.
	traceID := ""
	if tr := tbl.format.Trace; tr != nil {
		if tr.ID != "" {
			traceID = tr.IDName
			queries["requests"] = q(`SELECT time, {status} AS status, {raw_path} AS path, round({lat}, 3) AS seconds,
       {target} AS {target_col}, CAST({client} AS VARCHAR) AS client_ip,
       CAST(` + tr.ID + ` AS VARCHAR) AS ` + tr.IDName + `
FROM {t}
WHERE {where}
ORDER BY time DESC, ` + tr.IDName + `, path, client_ip
LIMIT 50`)
		} else {
			queries["requests"] = q(`SELECT time, {status} AS status, {raw_path} AS path, round({lat}, 3) AS seconds,
       {target} AS {target_col}, CAST({client} AS VARCHAR) AS client_ip
FROM {t}
WHERE {where}
ORDER BY time DESC, path, client_ip, {target_col}
LIMIT 50`)
		}
	}

	d := &Dashboard{
		Kind:          "http",
		Traceable:     tbl.format.Trace != nil,
		GeoIP:         geo,
		TraceIDColumn: traceID,
		Table:         t,
		Tables:        sc.charted,
		Format:        tbl.format.Name,
		Labels:        spec.Labels,
		From:          from.Format(time.RFC3339),
		To:            to.Format(time.RFC3339),
		DataFrom:      dataFrom.Format(time.RFC3339),
		DataTo:        dataTo.Format(time.RFC3339),
		Compare:       cmpMode,
		CompareFrom:   cmpFrom.Format(time.RFC3339),
		CompareTo:     cmpTo.Format(time.RFC3339),
		CompareNote:   cmpNote,
		BucketSeconds: bucket,
		HeatSeconds:   heatBucket,
		HeatFrom:      heatFrom.Format(time.RFC3339),
		Approx:        useRollup,
		ApproxBand:    approxBand,
		LatencyEdges:  LatencyEdges,
		Filter:        req.Filter,
		Panels:        make(map[string]*DashboardPanel, len(queries)),
		Groups:        []string{},
		Phases:        phaseNames,
		Events:        e.Events(from, to, maxDashEvents),
	}
	if side != nil {
		d.Side = side.info
	}
	d.Allowlist = e.allowState(req.ShowKnown)
	d.Traps, d.Countries = e.trapState(), e.countriesState()
	d.GuardDuty = len(e.findingTables()) > 0
	// Who was flagged on the days before is read once, for both lists that
	// count them.
	before := map[string]func(context.Context) string{}
	if !e.opts.Lazy {
		past := sync.OnceValue(func() string { return e.recordNote(ctx, tbl, to) })
		read := func(context.Context) string { return past() }
		before["suspects"], before["offenders"] = read, read
	}
	// The lists, in the page's order; the rest are the figures and charts.
	var core, lists []dashQuery
	for _, name := range listPanels {
		if q, ok := queries[name]; ok {
			lists = append(lists, dashQuery{name: name, sql: q, before: before[name]})
			delete(queries, name)
		}
	}
	for name, q := range queries {
		core = append(core, dashQuery{name: name, sql: q})
	}
	if stream == nil {
		core, lists = append(core, lists...), nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       = e.newQueryGroup()
		mu       sync.Mutex
		firstErr error
	)
	// set keeps what a query found, or its error if it is the first.
	set := func(what string, err error, keep func()) {
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", what, err)
				cancel()
			}
			return
		}
		keep()
	}
	wg.Go(func() {
		ds, err := e.deploys(ctx, t, spec, req.Filter.Group, from, to, dataFrom, dataTo)
		set("deploys", err, func() { d.Deploys = ds })
	})
	wg.Go(func() {
		cs, err := e.infraChanges(ctx, from, to)
		set("CloudTrail changes", err, func() { d.Changes = cs })
	})
	wg.Go(func() {
		hs, err := e.healthOutages(ctx, tbl.format, req.Filter.Group, req.Filter.Target, from, to)
		set("health checks", err, func() { d.Health = hs })
	})
	if len(e.slosOf(tbl)) > 0 {
		wg.Go(func() {
			out, err := e.SLOs(ctx, tbl.name)
			set("slos", err, func() { d.SLOs = out })
		})
	}
	for _, q := range core {
		wg.GoQuery(q.sql, func() {
			note := q.ready(ctx)
			res, err := e.Query(ctx, q.sql, 10000, "")
			set(q.name, err, func() {
				d.Panels[q.name] = &DashboardPanel{SQL: q.sql + ";", Result: res, Approx: approx[q.name], Note: note}
			})
		})
	}
	wg.Wait()
	if firstErr != nil {
		if errors.Is(firstErr, ErrCancelled) {
			return nil, ErrCancelled
		}
		return nil, firstErr
	}
	for _, r := range d.Panels["groups"].Result.Rows {
		if s, ok := r[0].(string); ok {
			d.Groups = append(d.Groups, s)
		}
	}
	delete(d.Panels, "groups")
	d.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	if stream == nil {
		return d, nil
	}
	for _, q := range lists {
		d.Pending = append(d.Pending, q.name)
	}
	if err := stream.first(d); err != nil {
		return d, err
	}
	// d is sent: the lists go out on their own.
	err = e.runPanels(ctx, lists, listWorkers, func(name string, p *DashboardPanel, err error) error {
		switch {
		case ctx.Err() != nil || errors.Is(err, ErrCancelled):
			return ErrCancelled
		case err != nil:
			return stream.late(PanelUpdate{Name: name, Error: err.Error()})
		}
		return stream.late(PanelUpdate{Name: name, SQL: p.SQL, Result: p.Result, Approx: approx[name], Note: p.Note})
	})
	return d, err
}

// dashQuery is a dashboard panel's name and SQL. before, if set, brings
// what the query reads next to the logs up to date, or says what it lacks.
type dashQuery struct {
	name, sql string
	before    func(ctx context.Context) string
}

func (q dashQuery) ready(ctx context.Context) string {
	if q.before == nil {
		return ""
	}
	return q.before(ctx)
}

// runPanels runs qs, workers at a time in their order, and hands each one
// to done as it finishes, one at a time. It stops at the first error done
// returns, and returns it; or ErrCancelled if ctx ends before all are done.
func (e *Engine) runPanels(ctx context.Context, qs []dashQuery, workers int, done func(name string, p *DashboardPanel, err error) error) error {
	if len(qs) == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type finished struct {
		name string
		p    *DashboardPanel
		err  error
	}
	next := make(chan dashQuery)
	out := make(chan finished)
	go func() {
		defer close(next)
		for _, q := range qs {
			select {
			case next <- q:
			case <-ctx.Done():
				return
			}
		}
	}()
	var wg sync.WaitGroup
	slots := e.newLazySlots()
	for range max(1, min(workers, len(qs))) {
		wg.Go(func() {
			for q := range next {
				note := q.ready(ctx)
				done := slots.take(q.sql)
				res, err := e.Query(ctx, q.sql, 10000, "")
				done()
				f := finished{name: q.name, err: err}
				if err == nil {
					f.p = &DashboardPanel{SQL: q.sql + ";", Result: res, Note: note}
				}
				select {
				case out <- f:
				case <-ctx.Done():
					return
				}
			}
		})
	}
	go func() {
		wg.Wait()
		close(out)
	}()
	var stop error
	handed := 0
	for f := range out {
		if stop == nil {
			handed++
			if stop = done(f.name, f.p, f.err); stop != nil {
				cancel()
			}
		}
	}
	if stop == nil && handed < len(qs) {
		return ErrCancelled
	}
	return stop
}
