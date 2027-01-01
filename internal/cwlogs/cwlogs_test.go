package cwlogs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/gzip"

	"github.com/pcmerc/local-athena/internal/duckext"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// fetchExtension downloads DuckDB's httpfs extension, which the sealed
// cache's reads go through, when it isn't in the extension folder yet.
var fetchExtension = (&duckext.Fetcher{}).Fetch

// fakeLogs answers DescribeLogGroups and FilterLogEvents as CloudWatch
// Logs does (JSON 1.1), from groups held in memory.
type fakeLogs struct {
	mu       sync.Mutex
	groups   map[string]*fakeGroup
	page     int // events per page
	failAt   int // the FilterLogEvents call that fails (from 1); 0: none
	calls    int
	starts   []int64 // each FilterLogEvents' startTime
	deny     string  // an operation refused with AccessDeniedException
	describe int
}

type fakeGroup struct {
	retention int
	events    []fakeEvent
}

type fakeEvent struct {
	ID     string `json:"eventId"`
	Ingest int64  `json:"ingestionTime"`
	Stream string `json:"logStreamName"`
	Msg    string `json:"message"`
	TS     int64  `json:"timestamp"`
}

func (f *fakeLogs) add(group string, at time.Time, msg string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.groups == nil {
		f.groups = map[string]*fakeGroup{}
	}
	g := f.groups[group]
	if g == nil {
		g = &fakeGroup{}
		f.groups[group] = g
	}
	ts := at.UnixMilli()
	g.events = append(g.events, fakeEvent{ID: fmt.Sprintf("%056d", len(g.events)+1) + strconv.Itoa(len(group)), Ingest: ts + 1500, Stream: "stream-1", Msg: msg, TS: ts})
}

func (f *fakeLogs) fail(w http.ResponseWriter, code, msg string) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.Header().Set("X-Amzn-ErrorType", code)
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]string{"__type": code, "message": msg})
}

func (f *fakeLogs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var in struct {
		Prefix    string `json:"logGroupNamePrefix"`
		NextToken string `json:"nextToken"`
		Group     string `json:"logGroupName"`
		Start     int64  `json:"startTime"`
		End       int64  `json:"endTime"`
	}
	json.NewDecoder(r.Body).Decode(&in)
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "Logs_20140328.")
	if op == f.deny {
		f.fail(w, "AccessDeniedException", "User: tester is not authorized to perform: logs:"+op)
		return
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	switch op {
	case "DescribeLogGroups":
		f.describe++
		var names []string
		for n := range f.groups {
			if strings.HasPrefix(n, in.Prefix) {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		var out []map[string]any
		for _, n := range names {
			out = append(out, map[string]any{"logGroupName": n, "arn": "arn:aws:logs:us-east-1:123456789012:log-group:" + n + ":*",
				"retentionInDays": f.groups[n].retention, "creationTime": 1700000000000, "storedBytes": 1234})
		}
		json.NewEncoder(w).Encode(map[string]any{"logGroups": out})
	case "FilterLogEvents":
		f.calls++
		if f.calls == f.failAt {
			f.fail(w, "InvalidParameterException", "made to fail")
			return
		}
		g := f.groups[in.Group]
		if g == nil {
			f.fail(w, "ResourceNotFoundException", "The specified log group does not exist.")
			return
		}
		if in.NextToken == "" {
			f.starts = append(f.starts, in.Start)
		}
		var match []fakeEvent
		for _, e := range g.events {
			if e.TS >= in.Start && e.TS <= in.End {
				match = append(match, e)
			}
		}
		sort.SliceStable(match, func(i, j int) bool { return match[i].TS < match[j].TS })
		off, _ := strconv.Atoi(in.NextToken)
		end := min(off+max(f.page, 1), len(match))
		out := map[string]any{"events": match[off:end]}
		if end < len(match) {
			out["nextToken"] = strconv.Itoa(end)
		}
		json.NewEncoder(w).Encode(out)
	default:
		f.fail(w, "UnknownOperationException", op)
	}
}

// awsEnv keeps the tests from AWS configuration on the machine.
func awsEnv(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDTEST")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "sekrit")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_ENDPOINT_URL", "")
	t.Setenv("AWS_ENDPOINT_URL_CLOUDWATCH_LOGS", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
}

var testNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

func openTest(t *testing.T, fake *fakeLogs, spec, cache string, clk *clock, key string) *Client {
	t.Helper()
	awsEnv(t)
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	s, err := ParseSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Open(context.Background(), Options{Spec: s, Endpoint: srv.URL, CacheDir: cache, Key: key, now: clk.now,
		Logf: func(f string, a ...any) { t.Logf(f, a...) }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

var (
	lambdaLines = []string{
		"INIT_START Runtime Version: nodejs:20.v31\tRuntime Version ARN: arn:aws:lambda:us-east-1::runtime:abc",
		"START RequestId: 0b4c7a3e-1111-4a7b-9c1d-2e3f4a5b6c7d Version: $LATEST",
		"2026-12-21T09:00:00.120Z\t0b4c7a3e-1111-4a7b-9c1d-2e3f4a5b6c7d\tERROR\tInvoke Error \t{\"errorType\":\"TypeError\"}",
		"2026-12-21T09:00:00.130Z\t0b4c7a3e-1111-4a7b-9c1d-2e3f4a5b6c7d\tINFO\tline one\nline two",
		"END RequestId: 0b4c7a3e-1111-4a7b-9c1d-2e3f4a5b6c7d",
		"REPORT RequestId: 0b4c7a3e-1111-4a7b-9c1d-2e3f4a5b6c7d\tDuration: 812.34 ms\tBilled Duration: 813 ms\tMemory Size: 512 MB\tMax Memory Used: 98 MB\t",
		`{"level":"warn","msg":"slow </script> & \u2028","requestId":"r-9"}`,
	}
	vpcCW = []string{
		`2 123456789010 eni-1235b8ca123456789 172.31.16.139 172.31.16.21 20641 22 6 20 4249 1766300000 1766300060 ACCEPT OK`,
		`2 123456789010 eni-1235b8ca123456789 172.31.9.69 172.31.9.12 49761 3389 6 20 4249 1766300000 1766300060 REJECT OK`,
		`2 123456789010 eni-1235b8ca123456789 - - - - - - - 1766300000 1766300060 - NODATA`,
		`2 123456789010 eni-1235b8ca123456789 172.31.9.69 172.31.9.12 49762 443 6 2 120 1766300000 1766300060 ACCEPT OK`,
		`2 123456789010 eni-1235b8ca123456789 172.31.9.70 172.31.9.12 49763 443 6 2 120 1766300000 1766300060 ACCEPT OK`,
	}
	wafCW = []string{
		`{"timestamp":1766300000000,"formatVersion":1,"webaclId":"arn:aws:wafv2:us-east-1:123456789012:regional/webacl/shop/1EXAMPLE","terminatingRuleId":"Default_Action","terminatingRuleType":"REGULAR","action":"ALLOW","httpRequest":{"clientIp":"203.0.113.9","country":"US","headers":[],"uri":"/","args":"","httpVersion":"HTTP/2.0","httpMethod":"GET","requestId":"r1"}}`,
		`{"timestamp":1766300001000,"formatVersion":1,"webaclId":"arn:aws:wafv2:us-east-1:123456789012:regional/webacl/shop/1EXAMPLE","terminatingRuleId":"SQLi","terminatingRuleType":"REGULAR","action":"BLOCK","httpRequest":{"clientIp":"198.51.100.7","country":"FR","headers":[],"uri":"/login","args":"id=1%27","httpVersion":"HTTP/1.1","httpMethod":"POST","requestId":"r2"}}`,
	}
	trailCW = []string{
		`{"eventVersion":"1.09","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::123456789012:user/bob","accountId":"123456789012","userName":"bob"},"eventTime":"2026-12-21T09:00:00Z","eventSource":"ec2.amazonaws.com","eventName":"DescribeInstances","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.5","userAgent":"aws-cli/2.15.0","eventID":"e1","readOnly":true,"eventType":"AwsApiCall","recipientAccountId":"123456789012"}`,
		`{"eventVersion":"1.09","userIdentity":{"type":"Root","arn":"arn:aws:iam::123456789012:root","accountId":"123456789012"},"eventTime":"2026-12-21T09:01:00Z","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.5","userAgent":"Mozilla","eventID":"e2","readOnly":false,"eventType":"AwsConsoleSignIn","recipientAccountId":"123456789012","responseElements":{"ConsoleLogin":"Success"}}`,
		`{"eventVersion":"1.09","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::123456789012:user/carol","accountId":"123456789012","userName":"carol"},"eventTime":"2026-12-21T09:02:00Z","eventSource":"iam.amazonaws.com","eventName":"AttachRolePolicy","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.5","userAgent":"aws-cli/2.15.0","eventID":"e3","readOnly":false,"eventType":"AwsApiCall","recipientAccountId":"123456789012"}`,
	}
)

// fill gives the fake four groups of different kinds, their events from
// before midnight to the morning of testNow.
func fill(f *fakeLogs) {
	at := testNow.Add(-14 * time.Hour) // 22:00 the day before
	step := func() time.Time { at = at.Add(17 * time.Minute); return at }
	for _, l := range lambdaLines {
		f.add("/aws/lambda/checkout", step(), l)
	}
	for _, l := range vpcCW {
		f.add("vpc-flow", step(), l)
	}
	f.add("vpc-flow", step(), "the flow log could not be delivered")
	for _, l := range wafCW {
		f.add("aws-waf-logs-shop", step(), l)
	}
	for _, l := range trailCW {
		f.add("Trail", step(), l)
	}
}

// files lists a folder's files of events, by format name.
func files(t *testing.T, dir string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, ".") {
			return nil
		}
		f := logformat.FromChunkName(strings.TrimSuffix(filepath.Base(p), ".sealed"))
		if f == nil {
			t.Errorf("a file that is not one of events: %s", rel)
			return nil
		}
		out[f.Name] = append(out[f.Name], rel)
		return nil
	})
	return out
}

func gunzip(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func group(c *Client, name string) *Group {
	for _, g := range c.groups {
		if g.Name == name {
			return g
		}
	}
	return nil
}

func load(t *testing.T, srcs []engine.Source, o engine.Options) (*engine.Engine, map[string]string) {
	t.Helper()
	o.Sources = srcs
	e, err := engine.Open(o)
	if err != nil {
		if errors.Is(err, engine.ErrNoHTTPFS) {
			t.Skipf("DuckDB's httpfs extension can't be had here: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]string{}
	for _, ts := range st.Tables {
		counts[ts.Table] = fmt.Sprintf("%d/%d", ts.Rows, ts.UnparsedRows)
	}
	return e, counts
}

func queryRow(t *testing.T, e *engine.Engine, q string) string {
	t.Helper()
	res, err := e.Query(context.Background(), q, 100, "")
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	var rows []string
	for _, r := range res.Rows {
		var cells []string
		for _, v := range r {
			cells = append(cells, fmt.Sprint(v))
		}
		rows = append(rows, strings.Join(cells, "|"))
	}
	return strings.Join(rows, "\n")
}

func TestPull(t *testing.T) {
	fake := &fakeLogs{page: 2}
	fill(fake)
	cache := t.TempDir()
	clk := &clock{t: testNow}
	c := openTest(t, fake, "cloudwatch:*", cache, clk, "")
	if len(c.Groups()) != 4 || c.Account() != "123456789012" || c.Region() != "us-east-1" {
		t.Fatalf("groups %v, account %s, region %s", c.Groups(), c.Account(), c.Region())
	}
	if got := c.Identity(); got != "cloudwatch://123456789012/us-east-1/*" {
		t.Errorf("identity %s", got)
	}
	res, err := c.Pull(context.Background(), engine.DateRange{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Groups != 4 || res.Events != 18 {
		t.Errorf("result %+v", res)
	}
	// Each group's kind, told from its events.
	wantFormat := map[string]string{"/aws/lambda/checkout": "cloudwatch", "vpc-flow": "vpc", "aws-waf-logs-shop": "waf", "Trail": "cloudtrail"}
	for name, want := range wantFormat {
		g := group(c, name)
		root, _ := os.OpenRoot(g.dir)
		st, err := g.loadState(root)
		root.Close()
		if err != nil || st.Format != want || len(st.Spans) != 1 {
			t.Errorf("%s: state %+v, %v", name, st, err)
			continue
		}
		s := st.Spans[0]
		if s.Lo != testNow.Add(-24*time.Hour).UnixMilli() || s.Hi != testNow.UnixMilli() || s.HiFrom >= s.Hi {
			t.Errorf("%s: span %+v", name, s)
		}
	}
	vpc := files(t, group(c, "vpc-flow").dir)
	if len(vpc["vpc"]) == 0 || len(vpc["cloudwatch"]) != 1 {
		t.Errorf("vpc-flow's files: %v", vpc)
	}
	// The odd line went to cloudwatch_logs, as JSON.
	odd := gunzip(t, filepath.Join(group(c, "vpc-flow").dir, vpc["cloudwatch"][0]))
	if !strings.HasPrefix(odd, `{"timestamp":`) || !strings.Contains(odd, `"logGroup":"vpc-flow","logStream":"stream-1"`) || !strings.Contains(odd, "could not be delivered") {
		t.Errorf("odd line: %s", odd)
	}
	trail := files(t, group(c, "Trail").dir)
	doc := gunzip(t, filepath.Join(group(c, "Trail").dir, trail["cloudtrail"][0]))
	if !strings.HasPrefix(doc, `{"Records":[{"eventVersion"`) || !strings.HasSuffix(doc, "]}\n") {
		t.Errorf("CloudTrail file: %s", doc)
	}

	e, counts := load(t, sources(t, c), engine.Options{})
	want := map[string]string{"cloudwatch_logs": "8/0", "vpc_flow_logs": "5/0", "waf_logs": "2/0", "cloudtrail_logs": "3/0"}
	if fmt.Sprint(counts) != fmt.Sprint(want) {
		t.Errorf("rows/unparsed per table:\n got %v\nwant %v", counts, want)
	}
	got := queryRow(t, e, "SELECT log_group, log_stream, count(*), min(log_source(source_file)), bool_and(starts_with(source_file, 'cloudwatch:' || log_group || '/2026/12/')) FROM cloudwatch_logs GROUP BY ALL ORDER BY 1")
	if got != "/aws/lambda/checkout|stream-1|7|cloudwatch:/aws/lambda/checkout|true\nvpc-flow|stream-1|1|cloudwatch:vpc-flow|true" {
		t.Errorf("cloudwatch_logs:\n%s", got)
	}
	// What a message held, as it was, multi-line and HTML-ish text too.
	if got := queryRow(t, e, "SELECT message FROM cloudwatch_logs WHERE request_id = 'r-9' OR message LIKE '%line two' ORDER BY time"); got != "2026-12-21T09:00:00.130Z\t0b4c7a3e-1111-4a7b-9c1d-2e3f4a5b6c7d\tINFO\tline one\nline two\n"+lambdaLines[6] {
		t.Errorf("messages: %q", got)
	}
	if got := queryRow(t, e, "SELECT count(*), sum(bytes) FROM vpc_flow_logs WHERE action = 'ACCEPT'"); got != "3|4489" {
		t.Errorf("vpc: %s", got)
	}

	// Ten minutes on: a new event, one that came in late, and the ones
	// pulled already, which are not kept twice.
	pulled := fake.calls
	clk.set(testNow.Add(10 * time.Minute))
	fake.add("/aws/lambda/checkout", testNow.Add(-time.Minute), "a late one")
	fake.add("/aws/lambda/checkout", testNow.Add(5*time.Minute), "a new one")
	fake.starts = nil
	res, err = c.Pull(context.Background(), engine.DateRange{}, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.Events != 2 || fake.calls-pulled != 4 {
		t.Errorf("second pull: %+v, %d calls", res, fake.calls-pulled)
	}
	// It went back over the last two minutes (the events came 1.5 s late).
	if len(fake.starts) == 0 || fake.starts[0] != testNow.Add(-2*time.Minute).UnixMilli() {
		t.Errorf("pulled again from %v", fake.starts)
	}
	_, counts = load(t, sources(t, c), engine.Options{})
	if counts["cloudwatch_logs"] != "10/0" {
		t.Errorf("after the second pull: %v", counts)
	}
	// A third pull with nothing new keeps nothing.
	clk.set(testNow.Add(11 * time.Minute))
	if res, err = c.Pull(context.Background(), engine.DateRange{}, true); err != nil || res.Events != 0 {
		t.Errorf("third pull: %+v %v", res, err)
	}
}

func TestPullResumes(t *testing.T) {
	fake := &fakeLogs{page: 2, failAt: 3}
	for i := 0; i < 9; i++ {
		fake.add("/app", testNow.Add(-time.Duration(20-i)*time.Hour), fmt.Sprintf("event %d", i))
	}
	clk := &clock{t: testNow}
	c := openTest(t, fake, "cloudwatch:/app", t.TempDir(), clk, "")
	_, err := c.Pull(context.Background(), engine.DateRange{}, false)
	if err == nil || !strings.Contains(err.Error(), "made to fail") || !strings.Contains(err.Error(), "cloudwatch:/app") {
		t.Fatalf("pull: %v", err)
	}
	g := c.Groups()[0]
	root, _ := os.OpenRoot(g.dir)
	st, _ := g.loadState(root)
	root.Close()
	// The first two pages (four events, as the group's kind was told from
	// them) were kept.
	if len(st.Spans) != 1 || st.Spans[0].Hi != testNow.Add(-17*time.Hour).UnixMilli() {
		t.Errorf("after the failure: %+v", st.Spans)
	}
	res, err := c.Pull(context.Background(), engine.DateRange{}, false)
	if err != nil || res.Events != 5 {
		t.Fatalf("resumed: %+v %v", res, err)
	}
	_, counts := load(t, sources(t, c), engine.Options{})
	if counts["cloudwatch_logs"] != "9/0" {
		t.Errorf("rows: %v", counts)
	}
}

func TestSince(t *testing.T) {
	fake := &fakeLogs{page: 100}
	fake.add("/app", testNow.Add(-50*time.Hour), "two days ago")
	fake.add("/app", testNow.Add(-30*time.Hour), "yesterday")
	fake.add("/app", testNow.Add(-time.Hour), "today")
	clk := &clock{t: testNow}
	cache := t.TempDir()
	c := openTest(t, fake, "cloudwatch:/app", cache, clk, "")
	// Without --since, the last day.
	if res, err := c.Pull(context.Background(), engine.DateRange{}, false); err != nil || res.Events != 1 {
		t.Fatalf("pull: %+v %v", res, err)
	}
	// --since 3 days ago fills in the rest; --until stops before today.
	since := testNow.Truncate(24*time.Hour).AddDate(0, 0, -3)
	c.o.Since = since
	if res, err := c.Pull(context.Background(), engine.DateRange{Since: since, Until: testNow.Truncate(24*time.Hour).AddDate(0, 0, -1)}, false); err != nil || res.Events != 2 {
		t.Fatalf("with --since: %+v %v", res, err)
	}
	g := c.Groups()[0]
	if got := files(t, g.dir)["cloudwatch"]; len(got) != 3 || !strings.HasPrefix(got[0], "2026/12/19/") {
		t.Errorf("files %v", got)
	}
	// --keep cuts at the 20th: the 19th's file goes, and is forgotten.
	cut := testNow.Truncate(24*time.Hour).AddDate(0, 0, -1)
	if _, err := c.Pull(context.Background(), engine.DateRange{Since: cut}, false); err != nil {
		t.Fatal(err)
	}
	if got := files(t, g.dir)["cloudwatch"]; len(got) != 2 || !strings.HasPrefix(got[0], "2026/12/20/") {
		t.Errorf("after the cut: %v", got)
	}
	if _, err := os.Stat(filepath.Join(g.dir, "2026")); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(g.dir, "2026/12/19")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the emptied day's folder: %v", err)
	}
	root, _ := os.OpenRoot(g.dir)
	st, _ := g.loadState(root)
	root.Close()
	if len(st.Spans) != 1 || st.Spans[0].Lo != cut.UnixMilli() {
		t.Errorf("spans after the cut: %+v", st.Spans)
	}
}

func TestCommitRecovers(t *testing.T) {
	fake := &fakeLogs{page: 100}
	fake.add("/app", testNow.Add(-time.Hour), "an event")
	clk := &clock{t: testNow}
	c := openTest(t, fake, "cloudwatch:/app", t.TempDir(), clk, "")
	g := c.Groups()[0]
	// A commit cut short: the state says to move a file that is still in
	// .staging; another file there was never committed.
	name := logformat.ChunkName(testNow.Add(-2*time.Hour), "zz1", 1, logformat.CloudWatch)
	os.MkdirAll(filepath.Join(g.dir, stagingDir), 0o700)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	io.WriteString(zw, `{"timestamp":1766311200000,"ingestionTime":1766311200000,"logGroup":"/app","logStream":"s","id":"x","message":"committed"}`+"\n")
	zw.Close()
	os.WriteFile(filepath.Join(g.dir, stagingDir, name), buf.Bytes(), 0o600)
	os.WriteFile(filepath.Join(g.dir, stagingDir, "half-written.gz"), []byte("x"), 0o600)
	st := &state{V: stateVersion, Group: "/app", Journal: []step{{From: stagingDir + "/" + name, To: "2026/12/21/" + name}}}
	root, _ := os.OpenRoot(g.dir)
	if err := g.saveState(root, st); err != nil {
		t.Fatal(err)
	}
	root.Close()
	if _, err := c.Pull(context.Background(), engine.DateRange{}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(g.dir, "2026/12/21", name)); err != nil {
		t.Errorf("the committed file was not moved: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(g.dir, stagingDir)); len(ents) != 0 {
		t.Errorf(".staging still holds %v", ents)
	}
	// A state that names a file outside the folder is refused.
	root, _ = os.OpenRoot(g.dir)
	g.saveState(root, &state{V: stateVersion, Group: "/app", Journal: []step{{From: "../../x", To: "y"}}})
	_, err := g.loadState(root)
	root.Close()
	if err == nil || !strings.Contains(err.Error(), "outside") {
		t.Errorf("a journal out of the folder: %v", err)
	}
}

func TestCompact(t *testing.T) {
	fake := &fakeLogs{page: 100, groups: map[string]*fakeGroup{"/app": {}}}
	clk := &clock{}
	c := openTest(t, fake, "cloudwatch:/app", t.TempDir(), clk, "")
	g := c.Groups()[0]
	hour := testNow.Add(-5 * time.Hour)
	// A --follow check a minute: a file each.
	for i := range 6 {
		fake.add("/app", hour.Add(time.Duration(i)*time.Minute), fmt.Sprintf("event %d", i))
		clk.set(hour.Add(time.Duration(i)*time.Minute + 30*time.Second))
		if _, err := c.Pull(context.Background(), engine.DateRange{}, true); err != nil {
			t.Fatal(err)
		}
	}
	if got := files(t, g.dir)["cloudwatch"]; len(got) != 6 {
		t.Fatalf("files before: %v", got)
	}
	clk.set(testNow)
	if _, err := c.Pull(context.Background(), engine.DateRange{}, true); err != nil {
		t.Fatal(err)
	}
	got := files(t, g.dir)["cloudwatch"]
	if len(got) != 1 {
		t.Fatalf("files after: %v", got)
	}
	text := gunzip(t, filepath.Join(g.dir, got[0]))
	if strings.Count(text, "\n") != 6 || !strings.Contains(text, "event 0") || !strings.Contains(text, "event 5") {
		t.Errorf("put together: %s", text)
	}
}

func TestSealed(t *testing.T) {
	fake := &fakeLogs{page: 3}
	fill(fake)
	cache := t.TempDir()
	clk := &clock{t: testNow}
	key := "a cache key of more than thirty-two characters"
	c := openTest(t, fake, "cloudwatch:*", cache, clk, key)
	if _, err := c.Pull(context.Background(), engine.DateRange{}, false); err != nil {
		t.Fatal(err)
	}
	// Nothing from the events is on disk in plain text.
	filepath.WalkDir(cache, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, _ := os.ReadFile(p)
		for _, m := range []string{"203.0.113", "eni-1235b8ca", "RequestId", "ConsoleLogin"} {
			if bytes.Contains(data, []byte(m)) {
				t.Errorf("%s holds %q", p, m)
			}
		}
		return nil
	})
	if _, err := os.Stat(filepath.Join(cache, "cloudwatch")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a plain folder: %v", err)
	}
	g := group(c, "vpc-flow")
	rel := files(t, g.dir)["vpc"][0]
	text, err := readSealed(g, strings.TrimSuffix(rel, ".sealed"))
	if err != nil || !strings.Contains(string(text), "eni-1235b8ca") {
		t.Errorf("opened: %q %v", text, err)
	}
	// A sealed file put in another's place is refused.
	own, _ := os.ReadFile(filepath.Join(g.dir, rel))
	other := files(t, group(c, "Trail").dir)["cloudtrail"][0]
	data, _ := os.ReadFile(filepath.Join(group(c, "Trail").dir, other))
	os.WriteFile(filepath.Join(g.dir, rel), data, 0o600)
	if _, err := readSealed(g, strings.TrimSuffix(rel, ".sealed")); err == nil {
		t.Error("a file sealed for another name was opened")
	}
	os.WriteFile(filepath.Join(g.dir, rel), own, 0o600)

	// The relay answers only DuckDB's signed reads.
	srv, err := c.startServer()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get("http://" + srv.addr() + "/" + bucket + "/123456789012/us-east-1/" + g.sub + "/" + strings.TrimSuffix(rel, ".sealed"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("an unsigned read: %d", resp.StatusCode)
	}

	// The engine reads them through the relay.
	ext := os.Getenv("LOCAL_ATHENA_TEST_EXT_DIR")
	if ext == "" {
		ext = filepath.Join(os.TempDir(), fmt.Sprintf("local-athena-test-extensions-%d", os.Getuid()))
	}
	e, counts := load(t, sources(t, c), engine.Options{
		DBPath: filepath.Join(t.TempDir(), "c.enc.duckdb"), EncryptionKey: key, ExtensionDir: ext, FetchExtension: fetchExtension,
	})
	want := map[string]string{"cloudwatch_logs": "8/0", "vpc_flow_logs": "5/0", "waf_logs": "2/0", "cloudtrail_logs": "3/0"}
	if fmt.Sprint(counts) != fmt.Sprint(want) {
		t.Errorf("rows/unparsed per table:\n got %v\nwant %v", counts, want)
	}
	if got := queryRow(t, e, "SELECT min(source_file) LIKE 'cloudwatch:aws-waf-logs-shop/2026/12/2_/%.cw-waf.gz', min(log_source(source_file)) FROM waf_logs"); got != "true|cloudwatch:aws-waf-logs-shop" {
		t.Errorf("waf source_file: %s", got)
	}
	// The lockdown keeps SQL to the groups' own files.
	if err := e.Sandbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Query(context.Background(), "SELECT * FROM read_text('s3://"+bucket+"/123456789012/us-east-1/elsewhere/x.gz')", 1, ""); err == nil {
		t.Error("read outside the groups")
	}
}

func TestErrors(t *testing.T) {
	fake := &fakeLogs{page: 10}
	fake.add("/app", testNow.Add(-time.Hour), "x")
	fake.add("/aws/lambda/checkout", testNow.Add(-time.Hour), "y")
	awsEnv(t)
	srv := httptest.NewServer(fake)
	defer srv.Close()
	open := func(spec string) error {
		s, err := ParseSpec(spec)
		if err != nil {
			return err
		}
		_, err = Open(context.Background(), Options{Spec: s, Endpoint: srv.URL, CacheDir: t.TempDir(), now: func() time.Time { return testNow }})
		return err
	}
	if err := open("cloudwatch:/nope"); err == nil || !strings.Contains(err.Error(), `there is no log group "/nope" in us-east-1`) {
		t.Errorf("missing group: %v", err)
	}
	if err := open("cloudwatch:/no*"); err == nil || !strings.Contains(err.Error(), "no log group's name starts with") {
		t.Errorf("no group: %v", err)
	}
	// A name that only starts some groups' names: the * is suggested.
	if err := open("cloudwatch:/aws/lambda/"); err == nil || !strings.Contains(err.Error(), "but the names of 1 start with it: cloudwatch:/aws/lambda/* reads every one") {
		t.Errorf("a prefix without *: %v", err)
	}
	// A group named in full is read without DescribeLogGroups...
	fake.deny = "DescribeLogGroups"
	if err := open("cloudwatch:/app"); err != nil {
		t.Errorf("without DescribeLogGroups: %v", err)
	}
	// ... but a prefix needs it.
	if err := open("cloudwatch:/a*"); err == nil || !strings.Contains(err.Error(), "logs:DescribeLogGroups") {
		t.Errorf("a prefix without DescribeLogGroups: %v", err)
	}
	fake.deny = "FilterLogEvents"
	c := openTest(t, fake, "cloudwatch:/app", t.TempDir(), &clock{t: testNow}, "")
	if _, err := c.Pull(context.Background(), engine.DateRange{}, false); err == nil || !strings.Contains(err.Error(), "logs:FilterLogEvents on the log group") {
		t.Errorf("denied: %v", err)
	}
	if err := checkEndpoint("http://logs.example.com"); err == nil {
		t.Error("plain http to another machine was taken")
	}
	if err := checkEndpoint("https://user:pw@logs.example.com"); err == nil {
		t.Error("credentials in the endpoint were taken")
	}
}

func TestBusy(t *testing.T) {
	fake := &fakeLogs{page: 10}
	fake.add("/app", testNow.Add(-time.Hour), "x")
	c := openTest(t, fake, "cloudwatch:/app", t.TempDir(), &clock{t: testNow}, "")
	sources(t, c)
	g := c.Groups()[0]
	// Another process holds the lock: a second open file description
	// stands in for it.
	f, err := os.OpenFile(filepath.Join(g.dir, lockName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if ok, err := tryLock(f); !ok || err != nil {
		t.Skipf("can't lock here: %v %v", ok, err)
	}
	res, err := c.Pull(context.Background(), engine.DateRange{}, false)
	if err != nil || len(res.Busy) != 1 || res.Events != 0 {
		t.Errorf("busy: %+v %v", res, err)
	}
}

func TestParseSpec(t *testing.T) {
	for _, c := range []struct {
		in, want string
	}{
		{"cloudwatch:/aws/lambda/checkout", "/aws/lambda/checkout"},
		{"cloudwatch:/aws/lambda/*", "/aws/lambda/ prefix"},
		{"cloudwatch:*", " prefix"},
		{"cloudwatch:my-app.prod#1", "my-app.prod#1"},
		{"cloudwatch:", "error"},
		{"cloudwatch://aws/x", "error"},
		{"cloudwatch:/a*b", "error"},
		{"cloudwatch:/a b", "error"},
		{"cloudwatch:/a?", "error"},
		{"cloudwatch:arn:aws:logs:us-west-2:123456789012:log-group:/aws/lambda/checkout:*", "error"},
	} {
		s, err := ParseSpec(c.in)
		got := s.Group
		if s.Prefix {
			got += " prefix"
		}
		if err != nil {
			got = "error"
		}
		if got != c.want {
			t.Errorf("%s: %s (%v)", c.in, got, err)
		}
		if err == nil && s.String() != c.in {
			t.Errorf("%s: String %s", c.in, s.String())
		}
	}
	// An ARN, as the console has it: the error says what to write.
	for _, arn := range []string{"arn:aws:logs:us-west-2:123456789012:log-group:Shop_Logs:*", "arn:aws:logs:us-west-2:123456789012:log-group:Shop_Logs", "arn:aws-us-gov:logs:us-west-2:123456789012:log-group:Shop_Logs:log-stream:web-1"} {
		if _, err := ParseSpec("cloudwatch:" + arn); err == nil || !strings.Contains(err.Error(), "cloudwatch:Shop_Logs, with --region us-west-2 ") {
			t.Errorf("%s: %v", arn, err)
		}
	}
	seen := map[string]string{}
	for _, n := range []string{"/aws/lambda/checkout", "App", "app", "con", "a.b", "a~2Eb", strings.Repeat("x/", 200), strings.Repeat("x/", 199) + "y"} {
		d := groupDir(n)
		if prev, ok := seen[strings.ToLower(d)]; ok {
			t.Errorf("%q and %q share %s", prev, n, d)
		}
		seen[strings.ToLower(d)] = n
		if len(d) > 130 || strings.ContainsAny(d, "./\\:*?\"<>|") || strings.HasPrefix(d, ".") {
			t.Errorf("%q: folder %q", n, d)
		}
	}
	if groupDir("/aws/lambda/checkout") != "~2Faws~2Flambda~2Fcheckout" {
		t.Errorf("groupDir: %s", groupDir("/aws/lambda/checkout"))
	}
}

func TestGaps(t *testing.T) {
	st := &state{Spans: []span{{Lo: 10, Hi: 20, HiFrom: 18}, {Lo: 30, Hi: 40, HiFrom: 40}}}
	var got []string
	for c := int64(0); ; {
		g, ok := st.nextGap(c, 50)
		if !ok {
			break
		}
		got = append(got, fmt.Sprintf("%d-%d/%d", g.lo, g.hi, g.prev))
		c = g.hi + 1
	}
	if strings.Join(got, " ") != "0-9/-1 21-29/0 41-50/1" {
		t.Errorf("gaps: %v", got)
	}
	if g, ok := st.nextGap(15, 35); !ok || g.lo != 21 || g.hi != 29 || g.prev != 0 {
		t.Errorf("from inside a span: %+v %v", g, ok)
	}
	if _, ok := st.nextGap(31, 40); ok {
		t.Error("a gap inside a span")
	}
	a := [][2]int64{{1, 5}, {2, 3}, {4, 1}}
	b := [][2]int64{{2, 3}, {3, 9}}
	if got := fmt.Sprint(mergeTails(a, b)); got != "[[1 5] [2 3] [3 9] [4 1]]" {
		t.Errorf("merged tails: %s", got)
	}
}

// A run reading groups from several accounts or regions labels them with
// both, as one name there may be two groups.
func TestQualify(t *testing.T) {
	fake := &fakeLogs{page: 2}
	fill(fake)
	c := openTest(t, fake, "cloudwatch:/aws/lambda/*", t.TempDir(), &clock{t: testNow}, "")
	srcs := sources(t, c)
	if len(srcs) != 1 || srcs[0].Label != "cloudwatch:/aws/lambda/checkout" || srcs[0].Account != "123456789012" || c.Qualified() {
		t.Fatalf("%+v", srcs)
	}
	c.Qualify()
	srcs = sources(t, c)
	if len(srcs) != 1 || srcs[0].Label != "cloudwatch://123456789012/us-east-1//aws/lambda/checkout" || !c.Qualified() {
		t.Fatalf("qualified: %+v", srcs)
	}
	if srcs[0].Label != strings.TrimSuffix(c.Identity(), "*")+"checkout" {
		t.Errorf("label %s, identity %s", srcs[0].Label, c.Identity())
	}
}

func TestInFolder(t *testing.T) {
	long := "/aws/" + strings.Repeat("long-", 30) + "x"
	for src, want := range map[string]map[string]bool{
		"cloudwatch:/app":                 {"/app": true, "/app2": false, "/App": false, "/": false},
		"cloudwatch:/App":                 {"/App": true, "/app": false},
		"cloudwatch:/ap*":                 {"/app": true, "/app2": true, "/apple/X": true, "/App": false, "ap": false, "/a": false},
		"cloudwatch:*":                    {"/app": true, long: true, "X": true, "con": true},
		"cloudwatch:" + long:              {long: true, long + "y": false},
		"cloudwatch:/aws/long-*":          {long: true, "/aws/longer": false},
		"cloudwatch:" + long[:130] + "x*": {long: true, "/aws/long-": false}, // the folder doesn't say
		"cloudwatch:con*":                 {"con": true, "console": true, "co": false},
	} {
		spec, err := ParseSpec(src)
		if err != nil {
			t.Fatal(err)
		}
		for group, w := range want {
			if got := spec.InFolder(groupDir(group)); got != w {
				t.Errorf("%s has %s (%s): %v", src, group, groupDir(group), got)
			}
		}
	}
}

// A log group EventBridge sends GuardDuty's findings to is read as those.
func TestSecurityHubGroup(t *testing.T) {
	for _, msg := range []string{
		// From Security Hub CSPM, several findings to an event.
		`{"version":"0","id":"ev-1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123456789012","time":"2026-12-10T10:59:30Z","region":"us-east-1","resources":[],"detail":{"findings":[{"SchemaVersion":"2018-10-08","Id":"f1","ProductArn":"arn:aws:securityhub:us-east-1::product/aws/macie","GeneratorId":"macie","AwsAccountId":"123456789012","CreatedAt":"2026-12-10T10:50:00Z","UpdatedAt":"2026-12-10T10:50:00Z","Severity":{"Label":"HIGH"},"Title":"x","Resources":[]}]}}`,
		// And from the new Security Hub.
		`{"version":"0","id":"ev-2","detail-type":"Findings Imported V2","source":"aws.securityhub","account":"123456789012","time":"2026-12-10T10:59:30Z","region":"us-east-1","resources":[],"detail":{"findings":[{"class_uid":2002,"severity_id":4,"time":1796900370000,"metadata":{"version":"1.6.0","product":{"name":"Inspector"}},"finding_info":{"uid":"f2","title":"x"}}]}}`,
	} {
		f := tell([]event{{msg: msg}, {msg: msg}})
		if f == nil || f.Name != "securityhub" || !f.Matches(msg) || !plainLine(msg) {
			t.Errorf("told as %v: %.80s", f, msg)
		}
	}
}

func TestGuardDutyGroup(t *testing.T) {
	msg := `{"version":"0","id":"ev-1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123456789012","time":"2026-12-10T10:59:30Z","region":"us-east-1","resources":[],"detail":{"schemaVersion":"2.0","accountId":"123456789012","region":"us-east-1","partition":"aws","id":"f1","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/d1/finding/f1","type":"Recon:EC2/Portscan","severity":5,"createdAt":"2026-12-10T10:50:00.000Z","updatedAt":"2026-12-10T10:59:00.000Z","resource":{"resourceType":"Instance"},"service":{"count":1}}}`
	f := tell([]event{{msg: msg}, {msg: msg}})
	if f == nil || f.Name != "guardduty" || !f.Matches(msg) || !plainLine(msg) {
		t.Errorf("told as %v", f)
	}
}
