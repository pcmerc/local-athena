package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseReplayBase(t *testing.T) {
	for in, want := range map[string]string{
		"https://staging.example.com":        "https://staging.example.com",
		"https://Staging.Example.com/":       "https://staging.example.com",
		" http://localhost:8080/api/ ":       "http://localhost:8080/api",
		"https://[::1]:8443":                 "https://[::1]:8443",
		"https://staging.example.com/a%20b/": "https://staging.example.com/a%20b",
	} {
		got, err := ParseReplayBase(in)
		if err != nil || got != want {
			t.Errorf("%q: %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "staging.example.com", "ftp://example.com", "https://", "https://user:pw@example.com",
		"https://example.com/?a=1", "https://example.com/#x", "https://example.com/a b", "https://example.com/\u202e",
		"javascript:alert(1)", "https://example.com:99999", "https://exa\nmple.com",
	} {
		if got, err := ParseReplayBase(in); err == nil {
			t.Errorf("%q: took it as %q", in, got)
		}
	}
}

func TestReplayPath(t *testing.T) {
	for _, c := range []struct {
		in, path, host string
		drop, ok       bool
	}{
		{"https://ex.com:443/a/b?c=1", "/a/b?c=1", "ex.com", false, true},
		{"https://ex.com:443/a/b?c=1", "/a/b", "ex.com", true, true},
		{"HTTP://Ex.com", "/", "ex.com", false, true},
		{"https://ex.com?x=1", "/?x=1", "ex.com", false, true},
		{"https://ex.com/a#frag", "/a", "ex.com", false, true},
		{"/health?x=1", "/health?x=1", "", false, true},
		{"/a b\x00\u202e", "/a%20b%00%E2%80%AE", "", false, true},
		// The path never takes the host from the base URL.
		{"https://ex.com@evil.com/x", "/x", "evil.com", false, true},
		{"https://ex.com//evil.com/x", "//evil.com/x", "ex.com", false, true},
		{"-", "", "", false, false},
		{"wss://ex.com:443/socket", "", "", false, false},
		{"*", "", "", false, false},
		{"https://ex.com/" + strings.Repeat("a", maxReplayPath), "", "ex.com", false, false},
	} {
		p, h, ok := replayPath(c.in, c.drop)
		if p != c.path || h != c.host || ok != c.ok {
			t.Errorf("%.40q: %q %q %v, want %q %q %v", c.in, p, h, ok, c.path, c.host, c.ok)
		}
	}
}

func albReq(at time.Time, method, url, agent string, status int) string {
	return fmt.Sprintf(`https %s app/lb-a/1 10.1.1.1:1000 10.0.0.1:80 0.001 0.020 0.000 %d %d 10 100 "%s %s HTTP/1.1" "%s" - - arn:tg`,
		at.Format("2006-01-02T15:04:05.000000Z"), status, status, method, url, agent)
}

// replayFixture: 10:00-10:09, five GETs a minute (four with a query,
// mixed agents), a HEAD and a POST each minute, and some that can't be
// sent again.
func replayFixture(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	agents := []string{"Mozilla/5.0", "curl/8.1", "</script><script>alert(1)</script>", "evil\u2028`${globalThis.x}`\\", "-"}
	for m := 0; m < 10; m++ {
		at := base.Add(time.Duration(m) * time.Minute)
		for i := 0; i < 5; i++ {
			status := 200
			if m == 3 && i == 0 {
				status = 503
			}
			lines = append(lines, albReq(at.Add(time.Duration(i)*time.Second), "GET", fmt.Sprintf("https://shop.example.com:443/orders/%d?page=%d", 100+m, i), agents[i], status))
		}
		lines = append(lines, albReq(at.Add(10*time.Second), "HEAD", "https://shop.example.com:443/health", "probe/1", 200))
		lines = append(lines, albReq(at.Add(20*time.Second), "POST", "https://shop.example.com:443/cart", "Mozilla/5.0", 201))
	}
	lines = append(lines, albReq(base.Add(30*time.Second), "GET", "wss://shop.example.com:443/socket", "Mozilla/5.0", 101))
	lines = append(lines, albReq(base.Add(40*time.Second), "GET", "https://api.example.com:443/v1/items", "sdk/2", 200))
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	e := open(t, Options{Source: dir, Table: "alb_logs", DBPath: filepath.Join(t.TempDir(), "c.duckdb")})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

// replayData reads a const of the script back as JSON.
func replayData(t *testing.T, script, name string, v any) {
	t.Helper()
	for _, l := range strings.Split(script, "\n") {
		if rest, ok := strings.CutPrefix(l, "const "+name+" = "); ok {
			if err := json.Unmarshal([]byte(strings.TrimSuffix(rest, ";")), v); err != nil {
				t.Fatalf("%s: %v in %.200s", name, err, rest)
			}
			return
		}
	}
	t.Fatalf("no const %s in the script", name)
}

func TestReplay(t *testing.T) {
	e := replayFixture(t)
	ctx := context.Background()
	win := DashboardRequest{From: "2026-12-10T10:00:00Z", To: "2026-12-10T10:10:00Z"}

	r, err := e.Replay(ctx, ReplayRequest{DashboardRequest: win, Base: "https://staging.example.com/"})
	if err != nil {
		t.Fatal(err)
	}
	// 50 GETs, 10 HEADs and the other host's GET; the WebSocket can't go.
	if r.Recorded != 62 || r.Requests != 61 || r.Step != 1 || r.Seconds != 600 || r.File != "replay-alb_logs-20261210-1000.js" {
		t.Fatalf("replay: %+v", r)
	}
	notes := strings.Join(r.Notes, "\n")
	for _, want := range []string{"Left out: 10 POST.", "1 request is left out", "2 hosts (shop.example.com, api.example.com)", "query strings and user agents"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	if strings.Contains(notes, "the site these logs came from") {
		t.Error("staging taken for the logs' site")
	}
	s := r.Script
	var reqs [][]any
	var agents, routes []string
	var pace []int
	replayData(t, s, "REQUESTS", &reqs)
	replayData(t, s, "AGENTS", &agents)
	replayData(t, s, "ROUTES", &routes)
	replayData(t, s, "PACE", &pace)
	// Every value in the script is a constant's whole value, as JSON.
	for _, name := range []string{"DEFAULT_BASE_URL", "STEP", "HOLD", "EVERY", "PRE_VUS", "MAX_VUS"} {
		var v any
		replayData(t, s, name, &v)
	}
	if len(reqs) != 61 || len(pace) != 60 || pace[0] != 5 || pace[1] != 1 || pace[3] != 1 {
		t.Fatalf("%d requests, pace %v", len(reqs), pace)
	}
	sum := 0
	for _, n := range pace {
		sum += n
	}
	if sum != 62 { // the WebSocket too: the pace is what came
		t.Errorf("pace adds up to %d", sum)
	}
	// In the order they came: the first minute's five GETs, the other
	// host's GET, then the HEAD.
	first := []string{"/orders/100?page=0", "/orders/100?page=1", "/orders/100?page=2", "/orders/100?page=3", "/orders/100?page=4", "/health", "/v1/items"}
	for i, p := range first {
		if reqs[i][0] != p {
			t.Errorf("request %d: %v, want %s", i, reqs[i], p)
		}
	}
	if len(reqs[5]) != 4 || reqs[5][3] != "HEAD" || len(reqs[0]) != 3 {
		t.Errorf("methods: %v %v", reqs[0], reqs[5])
	}
	if reqs[4][1] != float64(-1) {
		t.Errorf("a - agent: %v", reqs[4])
	}
	if routes[int(reqs[0][2].(float64))] != "/orders/{n}" {
		t.Errorf("routes %v", routes)
	}
	// Hostile values stay data: escaped, printable, never code.
	if strings.Contains(s, "</script>") || strings.Contains(s, "\u2028") {
		t.Error("a logged value is in the script raw")
	}
	if !contains(agents, "\u003c/script\u003e\u003cscript\u003ealert(1)\u003c/script\u003e") || !contains(agents, "evil???`${globalThis.x}`\\") {
		t.Errorf("agents %q", agents)
	}
	for _, want := range []string{`const DEFAULT_BASE_URL = "https://staging.example.com";`, `const BASE_URL = (__ENV.BASE_URL || DEFAULT_BASE_URL)`,
		`executor: "ramping-arrival-rate"`, `const STEP = "10s";`, `const HOLD = "9s";`, "const EVERY = 1;", "redirects: 0", "Recorded: 62 requests, 1.61% answered 5xx"} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	if sent := runJS(t, s, 8); sent != nil {
		want := []jsReq{
			{"GET", "https://staging.example.com/orders/100?page=0", "Mozilla/5.0", "/orders/{n}"},
			{"GET", "https://staging.example.com/orders/100?page=1", "curl/8.1", "/orders/{n}"},
			{"GET", "https://staging.example.com/orders/100?page=2", "</script><script>alert(1)</script>", "/orders/{n}"},
			{"GET", "https://staging.example.com/orders/100?page=3", "evil???`${globalThis.x}`\\", "/orders/{n}"},
			{"GET", "https://staging.example.com/orders/100?page=4", "", "/orders/{n}"},
			{"HEAD", "https://staging.example.com/health", "probe/1", "/health"},
			{"GET", "https://staging.example.com/v1/items", "sdk/2", "/v1/items"},
			{"GET", "https://staging.example.com/orders/101?page=0", "Mozilla/5.0", "/orders/{n}"},
		}
		if fmt.Sprint(sent.Sent) != fmt.Sprint(want) {
			t.Errorf("k6 would send\n%v\nwant\n%v", sent.Sent, want)
		}
		if sent.Stages != 120 || sent.TimeUnit != "10s" || sent.Ran {
			t.Errorf("options: %+v", sent)
		}
	}

	// All methods, no query strings, a filter, sent to the logs' own site.
	r, err = e.Replay(ctx, ReplayRequest{DashboardRequest: DashboardRequest{From: win.From, To: win.To, Filter: DashboardFilter{Path: "/orders/{n}"}},
		Base: "https://shop.example.com", Methods: []string{"*"}, DropQuery: true})
	if err != nil {
		t.Fatal(err)
	}
	notes = strings.Join(r.Notes, "\n")
	if r.Requests != 50 || !strings.Contains(notes, "the site these logs came from") || !strings.Contains(notes, "Query strings are left out") {
		t.Errorf("filtered: %d, %s", r.Requests, notes)
	}
	if strings.Contains(r.Script, "?page") || !strings.Contains(r.Script, "path=/orders/{n}") {
		t.Errorf("filtered script: %.2000s", r.Script)
	}
	r, err = e.Replay(ctx, ReplayRequest{DashboardRequest: win, Base: "https://staging.example.com", Methods: []string{"post", "GET"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Recorded != 62 || !strings.Contains(strings.Join(r.Notes, " "), "POST requests go without a body") || strings.Join(r.Methods, ",") != "GET,POST" {
		t.Errorf("POST: %+v", r)
	}

	// A filter's value goes in as a parameter, never as SQL: a quote in it
	// matches nothing rather than ending a string.
	for _, ua := range []string{"curl/8.1' OR '1'='1", `curl/8.1" OR 1=1 --`} {
		_, err = e.Replay(ctx, ReplayRequest{DashboardRequest: DashboardRequest{From: win.From, To: win.To, Filter: DashboardFilter{UserAgent: ua}},
			Base: "https://staging.example.com"})
		if !errors.Is(err, ErrReplayEmpty) {
			t.Errorf("user agent %q: %v", ua, err)
		}
	}
	r, err = e.Replay(ctx, ReplayRequest{DashboardRequest: DashboardRequest{From: win.From, To: win.To, Filter: DashboardFilter{UserAgent: "curl/8.1"}},
		Base: "https://staging.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	replayData(t, r.Script, "AGENTS", &agents)
	if r.Requests == 0 || len(agents) != 1 || agents[0] != "curl/8.1" {
		t.Errorf("curl only: %d requests, agents %q", r.Requests, agents)
	}

	// Sampled: every 7th, at the full pace.
	r, err = e.Replay(ctx, ReplayRequest{DashboardRequest: win, Base: "https://staging.example.com", Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	if r.Step != 7 || r.Requests > 10 || !strings.Contains(strings.Join(r.Notes, " "), "every 7th") || !strings.Contains(r.Script, "const EVERY = 7;") {
		t.Errorf("sampled: %+v", r)
	}
	if sent := runJS(t, r.Script, 20); sent != nil {
		// 62 recorded, 9 in the script: k6's iterations walk through them in
		// order, each seven times.
		if len(sent.Sent) != 20 || sent.Sent[0] != sent.Sent[6] || sent.Sent[0] == sent.Sent[7] {
			t.Errorf("sampled sends: %v", sent.Sent)
		}
	}

	for name, c := range map[string]struct {
		req  ReplayRequest
		want string
	}{
		"no base":    {ReplayRequest{DashboardRequest: win}, "base URL"},
		"bad method": {ReplayRequest{DashboardRequest: win, Base: "https://s.example.com", Methods: []string{"GE T"}}, "isn't an HTTP method"},
		"too many":   {ReplayRequest{DashboardRequest: win, Base: "https://s.example.com", Max: MaxReplayMax + 1}, "requests"},
		"too long":   {ReplayRequest{DashboardRequest: DashboardRequest{From: "2026-12-09T00:00:00Z", To: "2026-12-10T10:10:00Z"}, Base: "https://s.example.com"}, "up to 24h"},
		"empty":      {ReplayRequest{DashboardRequest: DashboardRequest{From: "2026-12-10T11:00:00Z", To: "2026-12-10T12:00:00Z"}, Base: "https://s.example.com"}, "no GET and HEAD requests"},
		"only posts": {ReplayRequest{DashboardRequest: win, Base: "https://s.example.com", Methods: []string{"DELETE"}}, "it has 52 GET, 10 HEAD, 10 POST"},
	} {
		_, err := e.Replay(ctx, c.req)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if _, err := e.Replay(ctx, ReplayRequest{DashboardRequest: DashboardRequest{From: "2026-12-10T11:00:00Z", To: "2026-12-10T12:00:00Z"}, Base: "https://s.example.com"}); !errors.Is(err, ErrReplayEmpty) {
		t.Errorf("empty: %v", err)
	}
	// A script too big is refused, not cut short.
	defer func(n int) { maxReplayBytes = n }(maxReplayBytes)
	maxReplayBytes = 600
	if _, err := e.Replay(ctx, ReplayRequest{DashboardRequest: win, Base: "https://s.example.com"}); err == nil || !strings.Contains(err.Error(), "would be over 1 MB") {
		t.Errorf("too big: %v", err)
	}
	if r, err := e.Replay(ctx, ReplayRequest{DashboardRequest: win, Base: "https://s.example.com", Max: 5}); err != nil || r.Requests > 5 {
		t.Errorf("sampled to fit: %v", err)
	}
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

type jsReq struct{ Method, URL, Agent, Name string }

type jsRun struct {
	Sent     []jsReq
	Stages   int
	TimeUnit string
	Ran      bool // whether a logged value ran as code
}

// runJS runs the script in node, when there is a node, with stand-ins
// for k6's modules: what its first n iterations would send, and its
// options. nil without node.
func runJS(t *testing.T, script string, n int) *jsRun {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		return nil
	}
	body := strings.NewReplacer(
		`import http from "k6/http";`, "",
		`import exec from "k6/execution";`, "",
		"export const options", "const options",
		"export default function ()", "function iteration()",
	).Replace(script)
	harness := `globalThis.__ENV = {};
const sent = [];
const http = { request: (m, u, body, p) => sent.push({ Method: m, URL: u, Agent: p.headers["User-Agent"] || "", Name: p.tags.name }) };
let iter = 0;
const exec = { scenario: { get iterationInTest() { return iter; } } };
` + body + `
for (iter = 0; iter < ` + fmt.Sprint(n) + `; iter++) iteration();
const sc = options.scenarios.replay;
console.log(JSON.stringify({ Sent: sent, Stages: sc.stages.length, TimeUnit: sc.timeUnit, Ran: globalThis.x !== undefined }));
`
	p := filepath.Join(t.TempDir(), "replay.mjs")
	if err := os.WriteFile(p, []byte(harness), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, p).Output()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var r jsRun
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("node said %s: %v", out, err)
	}
	return &r
}

func TestReplayVegeta(t *testing.T) {
	e := replayFixture(t)
	ctx := context.Background()
	win := DashboardRequest{From: "2026-12-10T10:00:00Z", To: "2026-12-10T10:10:00Z"}
	if _, err := e.Replay(ctx, ReplayRequest{DashboardRequest: win, Base: "https://staging.example.com", Tool: "jmeter"}); err == nil {
		t.Error("jmeter: want an error")
	}
	r, err := e.Replay(ctx, ReplayRequest{DashboardRequest: win, Base: "https://staging.example.com/", Tool: "Vegeta", FileName: "t.json"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Tool != ReplayVegeta || r.Requests != 61 || r.File != "replay-alb_logs-20261210-1000.json" {
		t.Fatalf("replay: %+v", r)
	}
	// 62 recorded in 600 s is about one every 10 s: under one a second,
	// so the rate is a minute's.
	if r.Rate != "6/1m" || r.Command != "vegeta attack -format=json -targets=t.json -rate=6/1m -duration=10m -redirects=-1 | vegeta report" {
		t.Errorf("rate %q, command %q", r.Rate, r.Command)
	}
	notes := strings.Join(r.Notes, "\n")
	for _, want := range []string{"one steady rate", "average, 0.1 a second", "busiest 10 seconds had 0.5 a second", "add -header 'Host: …' to vegeta attack"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	if strings.Contains(notes, "HEADERS") {
		t.Errorf("a k6 note in vegeta's: %s", notes)
	}
	lines := strings.Split(strings.TrimSuffix(r.Script, "\n"), "\n")
	if len(lines) != 61 {
		t.Fatalf("%d targets", len(lines))
	}
	var got []vegetaTarget
	for _, l := range lines {
		var v vegetaTarget
		dec := json.NewDecoder(strings.NewReader(l))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("%s: %v", l, err)
		}
		got = append(got, v)
	}
	want := []vegetaTarget{
		{"GET", "https://staging.example.com/orders/100?page=0", map[string][]string{"User-Agent": {"Mozilla/5.0"}}},
		{"GET", "https://staging.example.com/orders/100?page=1", map[string][]string{"User-Agent": {"curl/8.1"}}},
		{"GET", "https://staging.example.com/orders/100?page=2", map[string][]string{"User-Agent": {"</script><script>alert(1)</script>"}}},
		{"GET", "https://staging.example.com/orders/100?page=3", map[string][]string{"User-Agent": {"evil???`${globalThis.x}`\\"}}},
		{"GET", "https://staging.example.com/orders/100?page=4", nil},
		{"HEAD", "https://staging.example.com/health", map[string][]string{"User-Agent": {"probe/1"}}},
	}
	for i, w := range want {
		if !reflect.DeepEqual(got[i], w) {
			t.Errorf("target %d: %+v, want %+v", i, got[i], w)
		}
	}
	// A user agent can't add a header line or end the JSON early.
	for _, l := range lines {
		if strings.ContainsAny(l, "\r\u2028") {
			t.Errorf("raw control in %q", l)
		}
	}
	old := maxReplayBytes
	maxReplayBytes = 500
	defer func() { maxReplayBytes = old }()
	if _, err := e.Replay(ctx, ReplayRequest{DashboardRequest: win, Base: "https://staging.example.com", Tool: ReplayVegeta}); err == nil || !strings.Contains(err.Error(), "the targets would be over") {
		t.Errorf("too big: %v", err)
	}
}

func TestGoDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{time.Hour: "1h", 2 * time.Hour: "2h", 15 * time.Minute: "15m", 50 * time.Second: "50s", 90 * time.Second: "90s"} {
		if got := goDuration(d); got != want {
			t.Errorf("%s: %s, want %s", d, got, want)
		}
	}
	for r, want := range map[float64]string{0.1033: "0.1", 0.5: "0.5", 2.46: "2.5", 37.6: "38", 1234.4: "1,234"} {
		if got := rateText(r); got != want {
			t.Errorf("%v: %s, want %s", r, got, want)
		}
	}
}
