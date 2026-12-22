package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/redact"
)

// panelText is a panel's cols, row by row.
func panelText(t *testing.T, d *Dashboard, panel, cols string) string {
	t.Helper()
	p := d.Panels[panel]
	if p == nil {
		t.Fatalf("no %s panel", panel)
	}
	var out []string
	for i := range p.Result.Rows {
		var r []string
		for _, c := range strings.Split(cols, ",") {
			r = append(r, col(t, p.Result, i, c))
		}
		out = append(out, strings.Join(r, "|"))
	}
	return strings.Join(out, "\n")
}

var trailT0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// trailRec is a CloudTrail record, m minutes in; more replaces fields.
func trailRec(m int, who, service, name, ip string, readOnly bool, more map[string]any) map[string]any {
	ui := map[string]any{"type": "IAMUser", "userName": who, "arn": "arn:aws:iam::111111111111:user/" + who}
	switch {
	case who == "root":
		ui = map[string]any{"type": "Root", "arn": "arn:aws:iam::111111111111:root"}
	case strings.Contains(who, "/"):
		ui = map[string]any{"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/" + who}
	}
	r := map[string]any{"eventVersion": "1.09", "userIdentity": ui, "eventTime": trailT0.Add(time.Duration(m) * time.Minute).Format(time.RFC3339),
		"eventSource": service + ".amazonaws.com", "eventName": name, "awsRegion": "us-east-1", "sourceIPAddress": ip,
		"readOnly": readOnly, "eventType": "AwsApiCall", "recipientAccountId": "111111111111"}
	for k, v := range more {
		if v == nil {
			delete(r, k)
			continue
		}
		r[k] = v
	}
	return r
}

func trailSignInRec(m int, who, ip, result, mfa string) map[string]any {
	return trailRec(m, who, "signin", "ConsoleLogin", ip, false, map[string]any{"eventType": "AwsConsoleSignIn",
		"responseElements": map[string]any{"ConsoleLogin": result}, "additionalEventData": map[string]any{"MFAUsed": mfa}})
}

func trailFixture(t *testing.T, o Options) *Engine {
	t.Helper()
	params := func(kv ...any) map[string]any {
		p := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			p[kv[i].(string)] = kv[i+1]
		}
		return map[string]any{"requestParameters": p}
	}
	fail := func(code string) map[string]any { return map[string]any{"errorCode": code, "errorMessage": "no"} }
	const bad, home = "203.0.113.50", "198.51.100.7"
	var recs []map[string]any
	for i := range 10 {
		recs = append(recs, trailRec(i, "Mon/collector", "ec2", "DescribeInstances", "10.0.0.5", true, nil))
	}
	recs = append(recs,
		trailSignInRec(20, "alice", bad, "Failure", "No"),
		trailSignInRec(21, "alice", bad, "Failure", "No"),
		trailSignInRec(22, "alice", bad, "Success", "No"),
		trailRec(23, "alice", "cloudtrail", "StopLogging", bad, false, params("name", "main")),
		trailRec(24, "alice", "iam", "CreateAccessKey", bad, false, params("userName", "carol")),
		trailRec(25, "alice", "iam", "AttachUserPolicy", bad, false, params("userName", "carol", "policyArn", "arn:aws:iam::aws:policy/AdministratorAccess")),
		trailRec(26, "alice", "ec2", "AuthorizeSecurityGroupIngress", bad, false, params("groupId", "sg-1", "cidrIp", "0.0.0.0/0")),
		// To one address: no finding.
		trailRec(27, "Ops/bob", "ec2", "AuthorizeSecurityGroupIngress", home, false, params("groupId", "sg-2", "cidrIp", "198.51.100.7/32")),
		// Single sign-on: AWS can't see its MFA, so it isn't flagged.
		trailSignInRec(28, "Ops/bob", home, "Success", "No"),
		trailSignInRec(29, "root", home, "Success", "Yes"),
		// A service acting as root is not someone using it.
		trailRec(30, "root", "kms", "RotateKey", "kms.amazonaws.com", false, map[string]any{
			"userIdentity": map[string]any{"type": "Root", "invokedBy": "kms.amazonaws.com"}}),
		trailRec(40, "App/task", "s3", "GetObject", "10.0.0.9", true, fail("AccessDenied")),
		trailRec(41, "App/task", "s3", "GetObject", "10.0.0.9", true, fail("AccessDenied")),
		trailRec(42, "App/task", "ec2", "RunInstances", "10.0.0.9", false, fail("Client.UnauthorizedOperation")),
		trailRec(43, "App/task", "dynamodb", "PutItem", "10.0.0.9", false, fail("ThrottlingException")),
		// It doesn't say whether it reads, but its name does; and one that
		// tried to stop the trail and couldn't.
		trailRec(44, "Ops/bob", "ec2", "DescribeVpcs", home, true, map[string]any{"readOnly": nil}),
		trailRec(45, "Ops/bob", "cloudtrail", "StopLogging", home, false, fail("AccessDeniedException")),
	)
	doc, err := json.Marshal(map[string]any{"Records": recs})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "AWSLogs/111111111111/CloudTrail/us-east-1/2026/12/01/111111111111_CloudTrail_us-east-1_20261201T1100Z_a.json.gz"), string(doc))
	o.Source = dir
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestCloudTrailBoard(t *testing.T) {
	e := trailFixture(t, Options{})
	ctx := context.Background()
	board := func(f DashboardFilter) *Dashboard {
		t.Helper()
		d, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: f})
		if err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
		return d
	}
	// CloudTrail alone opens its board.
	d := board(DashboardFilter{})
	if d.Kind != "cloudtrail" || d.Labels.Group != "Account" || fmt.Sprint(d.Groups) != "[111111111111]" {
		t.Errorf("kind %s, labels %+v, groups %v", d.Kind, d.Labels, d.Groups)
	}
	// 27 calls: changes are alice's 4, bob's 1 and the service's; denied are
	// 2 sign-ins, 3 of App's and bob's; failed the throttled one.
	if got := panelText(t, d, "totals", "calls,changes,denied,failed,actors,root,signins,failed_signins,nomfa_signins"); got != "27|6|6|1|5|1|5|2|1" {
		t.Errorf("totals %s", got)
	}
	for _, c := range []struct{ panel, cols, want string }{
		{"outcomes", "action,calls", "read|14\nchange|6\ndenied|6\nfailed|1"},
		{"findings", "finding,event,actor,calls,resource,on_user", strings.Join([]string{
			"root user|ConsoleLogin|root|1|<nil>|<nil>",
			"logging or detection turned off|StopLogging|alice|1|main|<nil>",
			"security group open to everyone|AuthorizeSecurityGroupIngress|alice|1|sg-1|<nil>",
			"console sign-in without MFA|ConsoleLogin|alice|1|<nil>|<nil>",
			"credentials or MFA changed|CreateAccessKey|alice|1|<nil>|carol",
			"permissions changed|AttachUserPolicy|alice|1|arn:aws:iam::aws:policy/AdministratorAccess|carol",
			"console sign-in failed|ConsoleLogin|alice|2|<nil>|<nil>"}, "\n")},
		{"denied", "actor,event,error,calls", "App/task|GetObject|AccessDenied|2\nalice|ConsoleLogin|sign-in failed|2\nApp/task|RunInstances|Client.UnauthorizedOperation|1\nOps/bob|StopLogging|AccessDeniedException|1"},
		{"errors", "error,calls,top_call", "AccessDenied|2|s3:GetObject\nAccessDeniedException|1|cloudtrail:StopLogging\nClient.UnauthorizedOperation|1|ec2:RunInstances\nThrottlingException|1|dynamodb:PutItem"},
		{"regions", "region,calls,changes,failed", "us-east-1|27|6|7"},
	} {
		if got := panelText(t, d, c.panel, c.cols); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.panel, got, c.want)
		}
	}
	if got := panelText(t, d, "actors", "actor,type,calls,changes,denied"); !strings.HasPrefix(got, "alice|IAMUser|7|4|2\n") {
		t.Errorf("actors:\n%s", got)
	}
	if got := panelText(t, d, "sources", "client_ip,denied,changes"); !strings.HasPrefix(got, "10.0.0.9|3|0\n203.0.113.50|2|4\n") {
		t.Errorf("sources:\n%s", got)
	}
	// The latest panel leaves reads other than sign-ins out, unless they are asked for.
	if n := len(d.Panels["requests"].Result.Rows); n != 16 {
		t.Errorf("latest: %d rows", n)
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string // calls, and the latest panel's rows
	}{
		{DashboardFilter{Action: "READ"}, "14 14"},
		{DashboardFilter{Action: "denied"}, "6 6"},
		{DashboardFilter{Actor: "alice"}, "7 7"},
		{DashboardFilter{Actor: "Ops/bob", Service: "ec2"}, "2 1"},
		{DashboardFilter{Event: "DescribeInstances"}, "10 10"},
		{DashboardFilter{Error: "AccessDenied"}, "2 2"},
		{DashboardFilter{Region: "eu-west-1"}, "0 0"},
		{DashboardFilter{ClientIP: "203.0.113.50"}, "7 7"},
		{DashboardFilter{Group: "111111111111"}, "27 16"},
		{DashboardFilter{Actor: "x' OR 1=1 --"}, "0 0"},
		{DashboardFilter{Event: "{where}"}, "0 0"},
	} {
		d := board(c.f)
		if got := fmt.Sprint(panelText(t, d, "totals", "calls"), " ", len(d.Panels["requests"].Result.Rows)); got != c.want {
			t.Errorf("%+v: %s, want %s", c.f, got, c.want)
		}
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{Level: "ERROR"}, "level filter is not for cloudtrail_logs"},
		{DashboardFilter{Status: "5xx"}, "for HTTP logs"},
		{DashboardFilter{Path: "/"}, "no path"},
		{DashboardFilter{Actor: "a\nb"}, "control character"},
	} {
		if _, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: c.f}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.f, err, c.want)
		}
	}

	// 6 of the 13 calls from 10:20 on failed or were denied; App's 4 calls
	// aren't enough to name.
	x, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{From: "2026-12-01T10:00:00Z", To: "2026-12-01T11:00:00Z"},
		SelFrom: "2026-12-01T10:40:00Z", SelTo: "2026-12-01T10:44:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if x.Kind != "cloudtrail" || x.Unit != "calls" || x.Selected.Requests != 4 || x.Selected.Bad == nil || *x.Selected.Bad != 100 || x.Result == nil {
		t.Errorf("explain: %+v", x)
	}
}

// A redacted link names a caller by a label, and opens on the caller.
func TestCloudTrailRedactedActor(t *testing.T) {
	rd := redact.New([]byte("0123456789abcdef0123456789abcdef"))
	e := trailFixture(t, Options{Redactor: rd})
	for actor, calls := range map[string]string{"alice": "7", "App/task": "4"} {
		l := rd.Value(redact.FilterRole("actor"), actor)
		if l == actor || strings.Contains(l, "alice") || strings.Contains(l, "task") {
			t.Fatalf("%s redacted: %s", actor, l)
		}
		d, err := e.Dashboard(context.Background(), DashboardRequest{Last: -1, Filter: DashboardFilter{Actor: l}})
		if err != nil {
			t.Fatal(err)
		}
		if got := panelText(t, d, "totals", "calls"); got != calls {
			t.Errorf("%s (%s): %s calls, want %s", l, actor, got, calls)
		}
	}
	if _, err := e.Dashboard(context.Background(), DashboardRequest{Last: -1, Filter: DashboardFilter{Actor: "user-00000000"}}); err == nil || !strings.Contains(err.Error(), "no caller in this range") {
		t.Errorf("unknown label: %v", err)
	}
	// The panels' people and addresses have roles of their own.
	for c, want := range map[string]redact.Role{"actor": redact.Person, "top_actor": redact.Person, "on_user": redact.Person, "top_source": redact.Client, "client_ip": redact.Client} {
		if got := redact.ColumnRole(c); got != want {
			t.Errorf("%s: role %v", c, got)
		}
	}
}

func TestCloudWatchBoard(t *testing.T) {
	const fn, app, st = "/aws/lambda/checkout", "/ecs/shop", "2026/12/21/[$LATEST]abc"
	t0 := time.Date(2026, 12, 21, 5, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	id := func(n int) string { return fmt.Sprintf("c0ffee00-0000-4000-8000-%012d", n) }
	report := func(n int, ms string, more string) string {
		return "REPORT RequestId: " + id(n) + "\tDuration: " + ms + " ms\tBilled Duration: 1000 ms\tMemory Size: 1024 MB\tMax Memory Used: 512 MB\t" + more
	}
	lines := []string{
		// The same error twice (an order's number, a request and an address
		// apart), and once in the hour before.
		cwEvent(t, at(-50), fn, st, "2026-12-21T04:10:00.002Z\t"+id(9)+"\tERROR\tpayment failed for order 1 (a@example.com)"),
		cwEvent(t, at(1), fn, st, "2026-12-21T05:01:00.002Z\t"+id(1)+"\tERROR\tpayment failed for order 1234 (bob@example.com)"),
		cwEvent(t, at(2), fn, st, "2026-12-21T05:02:00.002Z\t"+id(2)+"\tERROR\tpayment failed for order 77 (eve@example.org)"),
		cwEvent(t, at(1), fn, st, report(1, "100.00", "Init Duration: 200.00 ms\t")),
		cwEvent(t, at(2), fn, st, report(2, "300.00", "")),
		// A timeout is one error: its REPORT line isn't counted again.
		cwEvent(t, at(3), fn, st, "2026-12-21T05:03:03.000Z "+id(3)+" Task timed out after 3.00 seconds"),
		cwEvent(t, at(3), fn, st, report(3, "3000.00", "Status: timeout")),
		// In the JSON format the report itself says.
		cwEvent(t, at(4), "/aws/lambda/json", st, `{"time":"2026-12-21T05:04:00Z","type":"platform.report","record":{"requestId":"`+id(4)+`","status":"timeout","metrics":{"durationMs":5000,"billedDurationMs":5000,"memorySizeMB":128,"maxMemoryUsedMB":64}}}`),
		cwEvent(t, at(5), "/aws/lambda/json", st, "RequestId: "+id(5)+" Error: Runtime exited with error: exit status 1\nRuntime.ExitError"),
		// An application's: JSON with pino's levels, and text with none.
		cwEvent(t, at(6), app, "web/1", `{"level":50,"msg":"db down\nat line 3","requestId":"r-9"}`),
		cwEvent(t, at(7), app, "web/1", `{"level":"warn","msg":"pool low: 3 left"}`),
		cwEvent(t, at(8), app, "web/1", "Traceback (most recent call last):\n  File \"x.py\""),
		cwEvent(t, at(9), app, "web/2", "ValueError: bad thing"),
		cwEvent(t, at(10), app, "web/2", "finished with 0 errors, no Exception: fine"),
		cwEvent(t, at(11), app, "web/2", `{"level":"info","msg":"Error: is only quoted"}`),
	}
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "2026/12/21", logformat.ChunkName(t0, "p1", 1, logformat.CloudWatch)), lines...)
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	board := func(f DashboardFilter) *Dashboard {
		t.Helper()
		d, err := e.Dashboard(ctx, DashboardRequest{From: "2026-12-21T05:00:00Z", To: "2026-12-21T06:00:00Z", Filter: f})
		if err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
		return d
	}
	d := board(DashboardFilter{})
	if d.Kind != "cloudwatch" || d.Labels.Group != "Log group" || len(d.Groups) != 3 {
		t.Errorf("kind %s, labels %+v, groups %v", d.Kind, d.Labels, d.Groups)
	}
	if got := panelText(t, d, "totals", "events,errors,warnings,invocations,functions,timeouts,crashes,cold_starts,p50_ms,prev_events,prev_errors"); got != "14|8|1|4|2|2|1|1|1650|1|1" {
		t.Errorf("totals %s", got)
	}
	// Errors first, each once, with how many there were in the hour before.
	got := panelText(t, d, "errors", "pattern,kind,events,before")
	for _, want := range []string{
		"payment failed for order # (#)|error|2|1\n", "Task timed out after # seconds|error|1|0", "db down at line #|error|1|0",
		"RequestId: # Error: Runtime exited with error: exit status # Runtime.ExitError|error|1|0", "ValueError: bad thing|error|1|0", "platform.report: timeout|error|1|0",
		`Traceback (most recent call last): File "x.py"|error|1|0`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("errors: no %q in\n%s", want, got)
		}
	}
	if !strings.HasPrefix(got, "payment failed") || !strings.HasSuffix(got, "pool low: # left|warning|1|0") || strings.Contains(got, "example.") || strings.Contains(got, "quoted") {
		t.Errorf("errors:\n%s", got)
	}
	for _, c := range []struct{ panel, cols, want string }{
		{"functions", "function,invocations,errors,timeouts,crashes,p50_ms,cold_starts,avg_cold_ms,peak memory %,gb_seconds", "json|1|2|1|1|5000|0|<nil>|50|0.6\ncheckout|3|3|1|0|300|1|200|50|3"},
		{"log_groups", "log_group,events,errors,warnings", "/aws/lambda/checkout|6|3|0\n/ecs/shop|6|3|1\n/aws/lambda/json|2|2|0"},
		{"slowest", "request_id,function,duration_ms", id(4) + "|json|5000\n" + id(3) + "|checkout|3000\n" + id(2) + "|checkout|300\n" + id(1) + "|checkout|100"},
	} {
		if got := panelText(t, d, c.panel, c.cols); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.panel, got, c.want)
		}
	}
	if n := len(d.Panels["requests"].Result.Rows); n != 9 {
		t.Errorf("latest: %d rows", n)
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string // events, errors, and the latest panel's rows
	}{
		{DashboardFilter{Action: "Error"}, "8|8 8"},
		{DashboardFilter{Action: "other"}, "5|0 5"},
		{DashboardFilter{Level: "error"}, "2|2 2"},
		{DashboardFilter{Level: "-"}, "9|5 9"},
		{DashboardFilter{Function: "checkout"}, "6|3 3"},
		{DashboardFilter{Stream: "web/2"}, "3|1 1"},
		{DashboardFilter{Request: id(1)}, "2|1 2"},
		// A message filters as the errors panel shows it.
		{DashboardFilter{Pattern: "payment failed for order # (#)"}, "2|2 2"},
		{DashboardFilter{Pattern: "db down at line #"}, "1|1 1"},
		{DashboardFilter{Group: "/ecs/shop"}, "6|3 4"},
		{DashboardFilter{Pattern: "x' OR '1'='1"}, "0|0 0"},
	} {
		d := board(c.f)
		if got := fmt.Sprint(panelText(t, d, "totals", "events,errors"), " ", len(d.Panels["requests"].Result.Rows)); got != c.want {
			t.Errorf("%+v: %s, want %s", c.f, got, c.want)
		}
	}
	// There is no client to filter by.
	for _, f := range []DashboardFilter{{ClientIP: "192.0.2.1"}, {Country: "US"}, {ASN: "AS1"}, {Listed: "tor"}} {
		if _, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: f}); err == nil || !strings.Contains(err.Error(), "no client address") {
			t.Errorf("%+v: %v", f, err)
		}
	}
	x, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{From: "2026-12-21T05:00:00Z", To: "2026-12-21T06:00:00Z"},
		SelFrom: "2026-12-21T05:01:00Z", SelTo: "2026-12-21T05:07:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if x.Kind != "cloudwatch" || x.BadName != "error" || x.Selected.Requests != 9 || x.Result == nil {
		t.Errorf("explain: %+v", x)
	}
}

// With GeoIP, CloudTrail's addresses have countries; the AWS services among
// its sources have none, and are no trouble.
func TestCloudTrailGeo(t *testing.T) {
	e := trailFixture(t, Options{GeoIP: testGeoDB(t)})
	ctx := context.Background()
	d, err := e.Dashboard(ctx, DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	if got := panelText(t, d, "countries", "country,calls,changes,denied,sources"); got != "-|14|0|3|2\nUS|7|4|2|1\nDE|5|1|1|1" {
		t.Errorf("countries:\n%s", got)
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{{DashboardFilter{Country: "us"}, "7"}, {DashboardFilter{Country: "-"}, "15"}, {DashboardFilter{ASN: "AS16509"}, "7"}} {
		d, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: c.f})
		if err != nil {
			t.Fatal(err)
		}
		if got := panelText(t, d, "totals", "calls"); got != c.want {
			t.Errorf("%+v: %s calls, want %s", c.f, got, c.want)
		}
	}
	if x, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{From: "2026-12-01T10:00:00Z", To: "2026-12-01T11:00:00Z"},
		SelFrom: "2026-12-01T10:20:00Z", SelTo: "2026-12-01T10:31:00Z"}); err != nil || x.Selected.Requests != 11 {
		t.Errorf("explain: %+v %v", x, err)
	}
}

// With GeoIP, a board with no client address asks for no countries.
func TestCloudWatchExplainGeo(t *testing.T) {
	if s := boardChangesSQL("cloudwatch", DashboardFilter{}, false, false); strings.Contains(s, "client_ip") {
		t.Errorf("a client in %s", s)
	}
	if s := boardChangesSQL("cloudtrail", DashboardFilter{}, true, false); !strings.Contains(s, "geo_country") {
		t.Error("no country for CloudTrail")
	}
}

// Every board has what the others do, by kind.
func TestBoardsComplete(t *testing.T) {
	keys := map[string]bool{}
	for _, bf := range boardFilters {
		keys[bf.key] = true
	}
	for name, b := range boards {
		if b.kind != name || boardQueries[name] == nil || boardLatest[name] == "" || boardBad[name].sql == "" || boardDims[name] == nil {
			t.Errorf("%s: a part is missing", name)
		}
		for k := range b.filters {
			if !keys[k] {
				t.Errorf("%s: filter %s isn't in boardFilters", name, k)
			}
		}
		for _, p := range []string{"totals", "series", "requests"} {
			if boardQueries[name][p] == "" {
				t.Errorf("%s: no %s query", name, p)
			}
		}
	}
}
