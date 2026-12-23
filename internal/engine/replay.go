package engine

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A replay turns a time range's requests into a k6 script
// (https://k6.io), to send them again as a load test, at the pace they
// came, in the order they came, with the user agents that sent them; or
// into targets for vegeta (https://github.com/tsenart/vegeta), which
// sends the same requests in the same order at one steady rate.
// local-athena only writes the script: whoever runs k6 picks when and
// where it goes.

// ReplayRequest is a dashboard range and filters, and how to make the
// script.
type ReplayRequest struct {
	DashboardRequest
	// Base is the URL the requests go to: each logged path goes after it.
	Base string `json:"base"`
	// Methods are the methods to replay: GET and HEAD when empty; "*" for
	// all. A log keeps no request bodies, so the others go without one.
	Methods []string `json:"methods,omitempty"`
	// DropQuery leaves the query strings out of the paths.
	DropQuery bool `json:"drop_query,omitempty"`
	// FileName is what the script will be called, for its own comments
	// (Replay.File when empty).
	FileName string `json:"-"`
	// Max is how many requests the script holds (DefaultReplayMax when 0).
	// A range with more is sampled: every nth, sent at the full pace.
	Max int `json:"max,omitempty"`
	// Tool is what runs it: ReplayK6 (the default) for a k6 script, or
	// ReplayVegeta for a vegeta targets file.
	Tool string `json:"tool,omitempty"`
}

// The tools a replay is written for.
const (
	ReplayK6     = "k6"
	ReplayVegeta = "vegeta"
)

// Replay is the script, and what it holds.
type Replay struct {
	// Script is the k6 script, or vegeta's targets: a JSON object a line
	// (vegeta attack -format=json).
	Script string `json:"script"`
	File   string `json:"file"` // a name for it: replay-alb_logs-20261210-1000.js
	Tool   string `json:"tool"` // ReplayK6 or ReplayVegeta
	// Command runs it, for the file named File; Rate and Duration are
	// vegeta's -rate and -duration.
	Command  string `json:"command"`
	Rate     string `json:"rate,omitempty"`
	Duration string `json:"duration,omitempty"`
	// Notes say what was left out or what to check before running it.
	Notes    []string `json:"notes"`
	Table    string   `json:"table"`
	From     string   `json:"from"`
	To       string   `json:"to"`
	Requests int      `json:"requests"` // in the script
	Recorded int64    `json:"recorded"` // in the range, of the methods picked
	Methods  []string `json:"methods"`  // the methods picked ("*" for all)
	Seconds  int      `json:"seconds"`  // how long the test runs
	Step     int      `json:"step"`     // the script has every Step-th request
}

const (
	DefaultReplayMax = 20000
	MaxReplayMax     = 100000
	// MaxReplayRange is the longest range a replay covers.
	MaxReplayRange = 24 * time.Hour
	maxReplayPath  = 8 << 10
	maxReplayAgent = 512
	maxReplayRoute = 200
	maxReplayBase  = 2048
)

// maxReplayBytes caps the data in a script: paths up to 8 KB each could
// otherwise make one of hundreds of megabytes. A variable for the tests.
var maxReplayBytes = 32 << 20

var (
	// ErrNoReplay means the table doesn't log each request's method and URL.
	ErrNoReplay = errors.New("these logs don't record each request's method and URL, so they can't be replayed: pick a table of load balancer, CloudFront, S3, API Gateway or web server logs")
	// ErrReplayEmpty means the range holds nothing to replay.
	ErrReplayEmpty = errors.New("nothing to replay")
)

// ParseReplayBase checks a base URL and gives it without a trailing slash:
// http or https, a host, and maybe a path; no user name or password (the
// script is a file people pass around), query or fragment.
func ParseReplayBase(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("give the base URL to send the requests to, such as https://staging.example.com")
	}
	if len(s) > maxReplayBase {
		return "", errors.New("the base URL is too long")
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return "", errors.New("the base URL can't hold spaces, controls or characters outside ASCII: percent-encode them")
		}
	}
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return "", fmt.Errorf("the base URL: %v", err)
	case u.Scheme != "http" && u.Scheme != "https":
		return "", errors.New("the base URL starts with https:// or http://")
	case u.Host == "" || u.Hostname() == "":
		return "", errors.New("the base URL needs a host: https://staging.example.com")
	case u.User != nil:
		return "", errors.New("leave the user name and password out of the base URL: the script would hold them; add an Authorization header to the k6 script's HEADERS, or give vegeta attack -header, instead")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#"):
		return "", errors.New("the base URL takes no query or #fragment: the logged paths bring their own")
	case u.Opaque != "":
		return "", errors.New("the base URL: write it as https://host/path")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("the base URL's port %q isn't one", p)
		}
	}
	return u.Scheme + "://" + strings.ToLower(u.Host) + strings.TrimRight(u.EscapedPath(), "/"), nil
}

// replayMethods checks the methods asked for; nil means all.
func replayMethods(ms []string) ([]string, error) {
	if len(ms) == 0 {
		return []string{"GET", "HEAD"}, nil
	}
	var out []string
	for _, m := range ms {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m == "*" || m == "ALL" {
			return nil, nil
		}
		if m == "" {
			continue
		}
		if !methodToken(m) {
			return nil, fmt.Errorf("%q isn't an HTTP method: give some of GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE, or all", m)
		}
		if !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return []string{"GET", "HEAD"}, nil
	}
	sort.Strings(out)
	return out, nil
}

func methodToken(m string) bool {
	if m == "" || len(m) > 20 {
		return false
	}
	for i := 0; i < len(m); i++ {
		if m[i] < 'A' || m[i] > 'Z' {
			return false
		}
	}
	return true
}

// replayBucket is how long each step of the pace is, for a range this long.
func replayBucket(d time.Duration) time.Duration {
	switch {
	case d <= 15*time.Minute:
		return 10 * time.Second
	case d <= 3*time.Hour:
		return time.Minute
	default:
		return 5 * time.Minute
	}
}

// replayPath is the part of a logged URL that goes after the base URL: the
// path and query, always starting with /, with spaces, controls and bytes
// outside ASCII percent-encoded; and the host it named, if any. ok is
// false when the URL can't be sent again (a request the server couldn't
// read, logged as "-", or a WebSocket).
func replayPath(raw string, dropQuery bool) (path, host string, ok bool) {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= ' ' || c >= 0x7f {
			fmt.Fprintf(&b, "%%%02X", c)
			continue
		}
		b.WriteByte(c)
	}
	s := b.String()
	lower := strings.ToLower(s)
	for _, scheme := range []string{"https://", "http://"} {
		if strings.HasPrefix(lower, scheme) {
			rest := s[len(scheme):]
			end := strings.IndexAny(rest, "/?#")
			if end < 0 {
				end = len(rest)
			}
			host = strings.ToLower(rest[:end])
			if at := strings.LastIndex(host, "@"); at >= 0 {
				host = host[at+1:]
			}
			if h, _, found := strings.Cut(host, ":"); found && !strings.HasPrefix(host, "[") {
				host = h
			}
			s = rest[end:]
			if s == "" || s[0] != '/' {
				s = "/" + s
			}
			break
		}
	}
	if !strings.HasPrefix(s, "/") {
		return "", "", false
	}
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i] // a browser never sends the fragment
	}
	if dropQuery {
		if i := strings.IndexByte(s, '?'); i >= 0 {
			s = s[:i]
		}
	}
	if len(s) > maxReplayPath {
		return "", host, false
	}
	return s, host, true
}

// printable keeps s to printable ASCII, cut to n bytes: anything else is ?.
func printable(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	b := []byte(s)
	for i, c := range b {
		if c < ' ' || c >= 0x7f {
			b[i] = '?'
		}
	}
	return string(b)
}

// Replay builds a k6 script that sends req's requests to req.Base.
func (e *Engine) Replay(ctx context.Context, req ReplayRequest) (*Replay, error) {
	tool := strings.ToLower(strings.TrimSpace(req.Tool))
	switch tool {
	case "":
		tool = ReplayK6
	case ReplayK6, ReplayVegeta:
	default:
		return nil, errors.New("a replay is written for k6 or vegeta")
	}
	base, err := ParseReplayBase(req.Base)
	if err != nil {
		return nil, err
	}
	methods, err := replayMethods(req.Methods)
	if err != nil {
		return nil, err
	}
	limit := req.Max
	switch {
	case limit == 0:
		limit = DefaultReplayMax
	case limit < 1 || limit > MaxReplayMax:
		return nil, fmt.Errorf("a script holds 1 to %d requests", MaxReplayMax)
	}
	sc, err := e.scope(ctx, req.DashboardRequest)
	if err != nil {
		return nil, err
	}
	tr := sc.tbl.format.Trace
	if sc.spec == nil || tr == nil || tr.Method == "" || tr.URL == "" {
		return nil, ErrNoReplay
	}
	if sc.to.Sub(sc.from) > MaxReplayRange {
		return nil, fmt.Errorf("a replay covers up to %s: pick a shorter range (this one is %s)", fmtDur(MaxReplayRange), fmtDur(sc.to.Sub(sc.from)))
	}
	t := sc.tbl.name
	method := "upper(trim(CAST(" + tr.Method + " AS VARCHAR)))"
	// The range, the filters and the methods go in as query parameters,
	// never as SQL: w is the rows, and args its values, in order.
	args := sqlArgs{sc.from, sc.to}
	conds, err := e.httpConds(sc.spec, t, sc.filter, args.bind)
	if err != nil {
		return nil, err
	}
	w := strings.Join(append([]string{"time >= ? AND time < ?"}, conds...), " AND ")

	// What is there, by method: what is kept, and what is left out.
	rows, err := e.db.QueryContext(ctx, fmt.Sprintf("SELECT coalesce(%s, ''), count(*) FROM %s WHERE %s GROUP BY 1 ORDER BY 2 DESC, 1", method, t, w), args...)
	if err != nil {
		return nil, e.replayErr(ctx, err)
	}
	type count struct {
		m string
		n int64
	}
	var kept int64
	var left []count
	var keptMethods []string
	for rows.Next() {
		var c count
		if err := rows.Scan(&c.m, &c.n); err != nil {
			rows.Close()
			return nil, err
		}
		if methods == nil || slices.Contains(methods, c.m) {
			kept += c.n
			keptMethods = append(keptMethods, c.m)
		} else {
			left = append(left, c)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, e.replayErr(ctx, err)
	}
	picked := "every method"
	if methods != nil {
		picked = strings.Join(methods, " and ")
	}
	if kept == 0 {
		msg := "no " + picked + " requests in this range"
		if methods == nil {
			msg = "no requests in this range"
		}
		if len(left) > 0 {
			var parts []string
			for _, c := range left[:min(len(left), 4)] {
				parts = append(parts, fmt.Sprintf("%s %s", commas(c.n), methodName(c.m)))
			}
			msg += " (it has " + strings.Join(parts, ", ") + ")"
		}
		return nil, fmt.Errorf("%w: %s", ErrReplayEmpty, msg)
	}
	if methods != nil {
		var in []string
		for _, m := range methods {
			in = append(in, args.bind(m))
		}
		w += " AND " + method + " IN (" + strings.Join(in, ", ") + ")"
	} else {
		w += " AND " + method + " IS NOT NULL"
	}

	// The pace: how many came in each step of the range.
	bucket := replayBucket(sc.to.Sub(sc.from))
	nb := int((sc.to.Sub(sc.from) + bucket - 1) / bucket)
	pace := make([]int64, nb)
	fromMS := sc.from.UnixMilli()
	q := fmt.Sprintf("SELECT CAST(floor((epoch_ms(time) - %d) / %d) AS BIGINT) AS b, count(*) FROM %s WHERE %s GROUP BY 1", fromMS, bucket.Milliseconds(), t, w)
	rows, err = e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, e.replayErr(ctx, err)
	}
	for rows.Next() {
		var b, n int64
		if err := rows.Scan(&b, &n); err != nil {
			rows.Close()
			return nil, err
		}
		if b >= 0 && b < int64(nb) {
			pace[b] += n
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, e.replayErr(ctx, err)
	}

	// How they went, to compare k6's figures with.
	spec := sc.spec
	var errs5 int64
	var p95 sql.NullFloat64
	lat95 := "NULL::DOUBLE"
	if spec.Latency != "" {
		lat95 = fmt.Sprintf("quantile_cont(%s, 0.95) FILTER (WHERE %s >= 0)", spec.Latency, spec.Latency)
	}
	statsQ := fmt.Sprintf("SELECT count(*) FILTER (WHERE %s BETWEEN 500 AND 599), %s FROM %s WHERE %s", spec.Status, lat95, t, w)
	if err := e.db.QueryRowContext(ctx, statsQ, args...).Scan(&errs5, &p95); err != nil {
		return nil, e.replayErr(ctx, err)
	}

	// The requests, in the order they came: every step-th of them.
	step := int((kept + int64(limit) - 1) / int64(limit))
	agent := "NULL"
	if tr.UserAgent != "" {
		agent = "CAST(" + tr.UserAgent + " AS VARCHAR)"
	}
	route := "CAST(" + e.pathSQL(spec.Path) + " AS VARCHAR)"
	q = fmt.Sprintf(`WITH r AS (
  SELECT time, %s AS m, CAST(%s AS VARCHAR) AS u, %s AS a, %s AS g FROM %s WHERE %s
), n AS (
  SELECT m, u, a, g, row_number() OVER (ORDER BY time, u, a, m) AS rn FROM r
)
SELECT m, u, a, g FROM n WHERE (rn - 1) %% %d = 0 ORDER BY rn LIMIT %d`, method, tr.URL, agent, route, t, w, step, limit)
	rows, err = e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, e.replayErr(ctx, err)
	}
	defer rows.Close()
	var reqs []replayReq
	agents, agentIx := []string{}, map[string]int{}
	routes, routeIx := []string{}, map[string]int{}
	hosts := map[string]int64{}
	unreadable, hidden := 0, 0
	size := 0 // about what the data comes to in the script, in bytes
	for rows.Next() {
		var m, u, a, g sql.NullString
		if err := rows.Scan(&m, &u, &a, &g); err != nil {
			return nil, err
		}
		path, host, ok := replayPath(u.String, req.DropQuery)
		if host != "" {
			hosts[host]++
		}
		if !ok || !u.Valid {
			unreadable++
			continue
		}
		if e.cantResend(m.String, u.String, path) {
			hidden++
			continue
		}
		r := replayReq{path: path, agent: -1, route: -1}
		if !methodToken(m.String) {
			unreadable++
			continue
		}
		if m.String != "GET" {
			r.method = m.String
		}
		size += len(path) + 16
		if s := strings.TrimSpace(a.String); a.Valid && s != "" && s != "-" {
			s = printable(s, maxReplayAgent)
			ix, seen := agentIx[s]
			if !seen {
				ix = len(agents)
				agents = append(agents, s)
				agentIx[s] = ix
				size += len(s) + 3
			}
			r.agent = ix
		}
		if g.Valid && g.String != "" {
			s := printable(g.String, maxReplayRoute)
			ix, seen := routeIx[s]
			if !seen {
				ix = len(routes)
				routes = append(routes, s)
				routeIx[s] = ix
				size += len(s) + 3
			}
			r.route = ix
		}
		if size > maxReplayBytes {
			// Rather than a script that repeats its first part for the rest
			// of the range.
			what := "script"
			if tool == ReplayVegeta {
				what = "targets"
			}
			return nil, fmt.Errorf("the %s would be over %d MB: hold fewer requests (they are sampled to fit), leave out the query strings, or pick a shorter range", what, max(maxReplayBytes>>20, 1))
		}
		reqs = append(reqs, r)
	}
	if err := rows.Err(); err != nil {
		return nil, e.replayErr(ctx, err)
	}
	if len(reqs) == 0 && hidden > 0 {
		return nil, fmt.Errorf("%w: the paths of the %s requests in this range are hidden (--hide-paths)", ErrReplayEmpty, picked)
	}
	if len(reqs) == 0 {
		return nil, fmt.Errorf("%w: none of the %s requests in this range has a URL that can be sent again", ErrReplayEmpty, picked)
	}

	out := &Replay{
		Table: t, From: sc.from.Format(time.RFC3339), To: sc.to.Format(time.RFC3339),
		Requests: len(reqs), Recorded: kept, Methods: methods, Step: step,
		Seconds: nb * int(bucket/time.Second),
		File:    fmt.Sprintf("replay-%s-%s.js", t, sc.from.Format("20060102-1504")),
		Notes:   []string{},
		Tool:    tool,
	}
	if tool == ReplayVegeta {
		out.File = strings.TrimSuffix(out.File, ".js") + ".json"
	}
	if methods == nil {
		out.Methods = []string{"*"}
	}
	note := func(f string, a ...any) { out.Notes = append(out.Notes, fmt.Sprintf(f, a...)) }

	baseURL, _ := url.Parse(base)
	baseHost := strings.ToLower(baseURL.Hostname())
	if hosts[baseHost] > 0 {
		note("%s is the site these logs came from: running this puts the load on it. Point it at a copy unless that is what you mean.", baseHost)
	}
	if step > 1 {
		note("The range has %s requests; the script holds every %s (%s of them) and sends them at the full recorded pace, so each is sent about %d times.",
			commas(kept), ordinal(step), commas(int64(len(reqs))), step)
	}
	if len(left) > 0 {
		var parts []string
		for _, c := range left[:min(len(left), 6)] {
			parts = append(parts, fmt.Sprintf("%s %s", commas(c.n), methodName(c.m)))
		}
		if len(left) > 6 {
			parts = append(parts, "and more")
		}
		if len(req.Methods) == 0 {
			note("Left out: %s. Only GET and HEAD are replayed unless you pick more methods: logs keep no request bodies, so the others would go without theirs.", strings.Join(parts, ", "))
		} else {
			note("Left out, as only %s were picked: %s.", picked, strings.Join(parts, ", "))
		}
	}
	var bodied []string
	for _, m := range keptMethods {
		if m != "GET" && m != "HEAD" && m != "OPTIONS" {
			bodied = append(bodied, methodName(m))
		}
	}
	if len(bodied) > 0 {
		note("%s requests go without a body, which logs don't keep: expect many to be refused, and check what they would change on the target first.", strings.Join(bodied, ", "))
	}
	if unreadable > 0 {
		what := commas(int64(unreadable)) + " requests are"
		if unreadable == 1 {
			what = "1 request is"
		}
		note("%s left out: the log holds no URL that can be sent again (one the load balancer couldn't read, a WebSocket, or one over 8 KB).", what)
	}
	if hidden > 0 {
		what := commas(int64(hidden)) + " requests are"
		if hidden == 1 {
			what = "1 request is"
		}
		note("%s left out: the path, or the query string, is hidden (--hide-paths).", what)
	}
	if len(hosts) > 1 {
		var names []string
		for h := range hosts {
			if hostLike(h) {
				names = append(names, h)
			}
		}
		sort.Slice(names, func(i, j int) bool {
			return hosts[names[i]] > hosts[names[j]] || hosts[names[i]] == hosts[names[j]] && names[i] < names[j]
		})
		if len(names) > 4 {
			names = append(names[:4], "…")
		}
		how := "set a Host header in HEADERS"
		if tool == ReplayVegeta {
			how = "add -header 'Host: …' to vegeta attack"
		}
		note("The requests name %d hosts (%s) and all go to %s: if the target routes by host, %s, or replay one host at a time.", len(hosts), strings.Join(names, ", "), baseHost, how)
	}
	if sc.tbl.format.Name == "s3" {
		note("S3 requests are signed: without your credentials most of these will get 403 AccessDenied.")
	}
	if req.DropQuery {
		note("Query strings are left out.")
	} else {
		note("The script holds the logged paths, query strings and user agents: keep it as you keep the logs.")
	}
	note("Logs keep no cookies, other headers or bodies, so the responses may differ from what the clients got. Redirects aren't followed: a client's next request is in the logs, and in the script.")
	var peak int64
	for _, n := range pace {
		peak = max64(peak, n)
	}
	if tool == ReplayVegeta {
		return vegetaTargets(out, req, base, agents, reqs, kept, peak, bucket)
	}

	// VUs: enough for the peak pace at the recorded p95, with room.
	perSec := float64(peak) / bucket.Seconds()
	lat := 1.0
	if p95.Valid && p95.Float64 > 0 {
		lat = math.Max(p95.Float64, 0.1)
	}
	pre := clampInt(int(math.Ceil(perSec*lat*2))+5, 5, 1000)
	maxVUs := clampInt(pre*4, 50, 10000)

	sum := replaySummary{
		table: t, from: sc.from, to: sc.to, base: base, picked: picked, kept: kept, n: len(reqs), step: step,
		errs5: errs5, p95: p95, latName: spec.Labels.Latency, bucket: bucket, filter: filterText(sc.filter), seconds: out.Seconds,
		file: out.File,
	}
	if fileNameOK(req.FileName) {
		sum.file = req.FileName
	}
	out.Script = replayScript(sum, out.Notes, agents, routes, reqs, pace, pre, maxVUs)
	out.Command = "k6 run " + sum.file
	return out, nil
}

// vegetaTarget is a request as vegeta reads it with -format=json.
type vegetaTarget struct {
	Method string              `json:"method"`
	URL    string              `json:"url"`
	Header map[string][]string `json:"header,omitempty"`
}

// vegetaTargets makes out vegeta's targets: the same requests, a JSON
// object a line. vegeta sends at one rate, not the recorded pace, so the
// command it gets is the range's average rate, for the range's length;
// the busiest stretch is said in a note.
func vegetaTargets(out *Replay, req ReplayRequest, base string, agents []string, reqs []replayReq, kept, peak int64, bucket time.Duration) (*Replay, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	for _, r := range reqs {
		t := vegetaTarget{Method: cmp.Or(r.method, "GET"), URL: base + r.path}
		if r.agent >= 0 {
			t.Header = map[string][]string{"User-Agent": {agents[r.agent]}}
		}
		if err := enc.Encode(t); err != nil {
			return nil, err
		}
		if b.Len() > maxReplayBytes {
			return nil, fmt.Errorf("the targets would be over %d MB: hold fewer requests (they are sampled to fit), leave out the query strings, or pick a shorter range", max(maxReplayBytes>>20, 1))
		}
	}
	out.Script = b.String()
	sec := max(out.Seconds, 1)
	avg := float64(kept) / float64(sec)
	if avg >= 1 {
		out.Rate = fmt.Sprintf("%d/1s", int(math.Round(avg)))
	} else {
		out.Rate = fmt.Sprintf("%d/1m", max(int(math.Round(avg*60)), 1))
	}
	file := out.File
	if fileNameOK(req.FileName) {
		file = req.FileName
	}
	out.Duration = goDuration(time.Duration(sec) * time.Second)
	out.Command = VegetaCommand(file, out.Rate, out.Duration)
	busiest := float64(peak) / bucket.Seconds()
	stretch := map[time.Duration]string{10 * time.Second: "10 seconds", time.Minute: "minute", 5 * time.Minute: "5 minutes"}[bucket]
	if stretch == "" {
		stretch = fmtDur(bucket)
	}
	out.Notes = append(out.Notes, fmt.Sprintf("vegeta sends at one steady rate, not the pace the requests came at: the command's -rate is the range's average, %s a second; its busiest %s had %s a second. vegeta sends the targets in the order they came, and starts again from the first if it runs out.",
		rateText(avg), stretch, rateText(busiest)))
	return out, nil
}

// VegetaCommand is the vegeta command line that sends a targets file at a
// rate for a duration.
func VegetaCommand(file, rate, duration string) string {
	return fmt.Sprintf("vegeta attack -format=json -targets=%s -rate=%s -duration=%s -redirects=-1 | vegeta report", file, rate, duration)
}

// rateText is requests a second, to a sensible precision.
func rateText(r float64) string {
	switch {
	case r >= 10:
		return commas(int64(math.Round(r)))
	case r >= 1:
		return strconv.FormatFloat(math.Round(r*10)/10, 'f', -1, 64)
	}
	return strconv.FormatFloat(math.Round(r*100)/100, 'f', -1, 64)
}

// goDuration is d as a Go duration, the way vegeta's -duration takes it:
// 1h, 15m, 50s.
func goDuration(d time.Duration) string {
	sec := int(d / time.Second)
	switch {
	case sec >= 3600 && sec%3600 == 0:
		return fmt.Sprintf("%dh", sec/3600)
	case sec >= 60 && sec%60 == 0:
		return fmt.Sprintf("%dm", sec/60)
	}
	return fmt.Sprintf("%ds", sec)
}

func (e *Engine) replayErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ErrCancelled
	}
	return err
}

type replayReq struct {
	path   string
	method string // "" for GET
	agent  int    // -1 for none
	route  int    // -1 for none
}

// MarshalJSON writes a request as the script reads it:
// [path, agent, route] or [path, agent, route, method].
func (r replayReq) MarshalJSON() ([]byte, error) {
	if r.method == "" {
		return json.Marshal([]any{r.path, r.agent, r.route})
	}
	return json.Marshal([]any{r.path, r.agent, r.route, r.method})
}

type replaySummary struct {
	table        string
	from, to     time.Time
	base, picked string
	kept         int64
	n, step      int
	errs5        int64
	p95          sql.NullFloat64
	latName      string
	bucket       time.Duration
	filter       string
	seconds      int
	file         string
}

// fileNameOK: a plain file name, safe to show in a comment.
func fileNameOK(s string) bool {
	if s == "" || len(s) > 100 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// jsComment makes s safe in a // comment: printable ASCII, one line.
func jsComment(s string) string { return printable(s, 4096) }

// hostLike: a host name or address as logs write them, and nothing else.
func hostLike(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c == '[' || c == ']' || c == ':') {
			return false
		}
	}
	return true
}

func methodName(m string) string {
	if m == "" {
		return "without a method"
	}
	return printable(m, 20)
}

func ordinal(n int) string {
	suffix := "th"
	switch {
	case n%100 >= 11 && n%100 <= 13:
	case n%10 == 1:
		suffix = "st"
	case n%10 == 2:
		suffix = "nd"
	case n%10 == 3:
		suffix = "rd"
	}
	return strconv.Itoa(n) + suffix
}

func clampInt(v, lo, hi int) int { return min(max(v, lo), hi) }

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// filterText is f as key=value pairs, by their JSON names: status=5xx.
func filterText(f DashboardFilter) string {
	b, err := json.Marshal(f)
	if err != nil {
		return ""
	}
	var m map[string]string
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	var parts []string
	for k, v := range m {
		parts = append(parts, k+"="+v)
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

// fmtDur writes d as 24h, 90m or 45s.
func fmtDur(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	default:
		return fmt.Sprintf("%ds", int(d.Round(time.Second)/time.Second))
	}
}

// k6Duration writes d as k6 reads it: 10s, 1m, 5m.
func k6Duration(d time.Duration) string {
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return fmt.Sprintf("%ds", d/time.Second)
}

// replayScript writes the k6 script. Every value from the logs is in the
// JSON data, never in the code: Go's JSON escapes <, >, & and the line
// separators, so it reads the same as a JavaScript literal.
func replayScript(s replaySummary, notes, agents, routes []string, reqs []replayReq, pace []int64, pre, maxVUs int) string {
	var b strings.Builder
	line := func(f string, a ...any) { b.WriteString(jsComment(fmt.Sprintf(f, a...)) + "\n") }
	para := func(text string) {
		for _, l := range wrapWords(text, 76) {
			line("// %s", l)
		}
	}
	para(fmt.Sprintf("A load test made by local-athena from %s: the %s requests of %s to %s UTC, sent again in the order they came, at the pace they came (%s at a time), with the user agents that sent them. local-athena sent nothing: k6 sends them, when you run it.",
		s.table, s.picked, s.from.Format("2006-01-02 15:04:05"), s.to.Format("2006-01-02 15:04:05"), fmtDur(s.bucket)))
	b.WriteString("//\n")
	line("//   k6 run %s", s.file)
	line("//   k6 run -e BASE_URL=https://staging.example.com -e RATE=2 %s", s.file)
	b.WriteString("//\n")
	para("BASE_URL is where the requests go, each logged path after it: " + s.base + " unless -e BASE_URL says otherwise. RATE scales the pace: 2 is twice the requests a second, 0.5 half; the requests keep their order and mix.")
	b.WriteString("//\n")
	rec := fmt.Sprintf("Recorded: %s requests", commas(s.kept))
	if s.kept > 0 {
		rec += fmt.Sprintf(", %.2f%% answered 5xx", 100*float64(s.errs5)/float64(s.kept))
	}
	if s.p95.Valid {
		name := s.latName
		if name == "" {
			name = "response time"
		}
		rec += fmt.Sprintf(", p95 %s %s", name, fmtSeconds(s.p95.Float64))
	}
	rec += fmt.Sprintf("; the test runs %s.", fmtDur(time.Duration(s.seconds)*time.Second))
	if s.step > 1 {
		rec += fmt.Sprintf(" The script holds every %s request (%s of them).", ordinal(s.step), commas(int64(s.n)))
	}
	para(rec)
	if s.filter != "" {
		for i, l := range wrapWords("Filtered as the dashboard was: "+s.filter, 74) {
			if i == 0 {
				line("// %s", l)
			} else {
				line("//   %s", l)
			}
		}
	}
	for _, n := range notes {
		b.WriteString("//\n")
		for _, l := range wrapWords(n, 74) {
			line("// %s", l)
		}
	}
	// The code is fixed text. What came from the logs, or from whoever made
	// the script, goes in only as a constant's whole value, written as JSON
	// on its own: never inside a string, or beside one.
	constant := func(name string, v any) {
		j, err := json.Marshal(v)
		if err != nil {
			panic(err) // strings, ints and slices of them always marshal
		}
		b.WriteString("const " + name + " = ")
		b.Write(j)
		b.WriteString(";\n")
	}
	b.WriteString(`
import http from "k6/http";
import exec from "k6/execution";

// Where the requests go unless -e BASE_URL says otherwise.
`)
	constant("DEFAULT_BASE_URL", s.base)
	b.WriteString(`const BASE_URL = (__ENV.BASE_URL || DEFAULT_BASE_URL).replace(/\/+$/, "");
const RATE = Number(__ENV.RATE || 1);
if (!(RATE > 0 && RATE <= 100)) throw new Error("RATE is a number above 0, up to 100");

// Headers sent with every request: add what the target needs, such as an
// Authorization header for a test account, or a Host when it routes by host.
const HEADERS = {};

`)
	line("// How many requests came in each %s of the range, in order.", fmtDur(s.bucket))
	constant("PACE", pace)
	b.WriteString("// How long each of those steps is, and how long a step's pace holds after\n// the second that reaches it.\n")
	constant("STEP", k6Duration(s.bucket))
	constant("HOLD", k6Duration(s.bucket-time.Second))
	b.WriteString("// The script holds every EVERY-th request of the range: each stands in for\n// EVERY of them.\n")
	constant("EVERY", s.step)
	b.WriteString("// Virtual users k6 starts with, and the most it may add when responses are slow.\n")
	constant("PRE_VUS", pre)
	constant("MAX_VUS", maxVUs)
	b.WriteString("\n")
	constant("AGENTS", agents)
	b.WriteString("// Each request's path as k6 groups its figures: the dashboard's pattern.\n")
	constant("ROUTES", routes)
	b.WriteString("// [path, user agent (-1: k6's own), route, method if not GET]\n")
	constant("REQUESTS", reqs)
	b.WriteString(`
const per = (n) => Math.round(n * RATE);

export const options = {
  discardResponseBodies: true,
  scenarios: {
    replay: {
      executor: "ramping-arrival-rate",
      startRate: per(PACE[0]),
      timeUnit: STEP,
      preAllocatedVUs: Math.ceil(PRE_VUS * Math.max(RATE, 1)),
      maxVUs: Math.ceil(MAX_VUS * Math.max(RATE, 1)),
      // Each step of the range: a second to reach its pace, then that pace.
      stages: PACE.flatMap((n) => [{ target: per(n), duration: "1s" }, { target: per(n), duration: HOLD }]),
    },
  },
};

export default function () {
  const i = exec.scenario.iterationInTest;
  const r = REQUESTS[Math.floor(i / (EVERY * RATE)) % REQUESTS.length];
  const headers = Object.assign({}, HEADERS);
  if (r[1] >= 0) headers["User-Agent"] = AGENTS[r[1]];
  http.request(r[3] || "GET", BASE_URL + r[0], null, {
    headers,
    redirects: 0,
    tags: { name: r[2] >= 0 ? ROUTES[r[2]] : "other" },
  });
}
`)
	return b.String()
}

// wrapWords breaks s into lines of at most n bytes, at spaces.
func wrapWords(s string, n int) []string {
	var out []string
	cur := ""
	for _, w := range strings.Fields(s) {
		if cur != "" && len(cur)+1+len(w) > n {
			out = append(out, cur)
			cur = w
			continue
		}
		if cur != "" {
			cur += " "
		}
		cur += w
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}
